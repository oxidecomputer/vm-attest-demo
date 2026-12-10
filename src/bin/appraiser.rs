// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use clap_verbosity::{InfoLevel, Verbosity};
use dice_verifier::Corim;
use log::{debug, info};
use sha2::{Digest, Sha256};
use std::{fs, net::TcpStream, os::unix::net::UnixStream, path::PathBuf};
use vm_attest::{QualifyingData, VmInstanceConf};
use vm_attest_demo::{
    AttestedData, AttestedData2, VmInstanceClient, VmInstanceRotSocketClient,
    VmInstanceRotVsockClient, VmInstanceTcp,
};
use vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};
use x509_cert::{
    Certificate,
    der::{Decode, asn1::Utf8StringRef},
};

// utility function to get common name from cert subject
fn get_cert_cn(cert: &Certificate) -> Option<Utf8StringRef<'_>> {
    use const_oid::db::rfc4519::COMMON_NAME;

    for elm in cert.tbs_certificate.subject.0.iter() {
        for atav in elm.0.iter() {
            if atav.oid == COMMON_NAME {
                return Some(
                    Utf8StringRef::try_from(&atav.value)
                        .expect("Decode name attribute value to UTF8 string"),
                );
            }
        }
    }

    None
}

#[derive(Debug, Subcommand)]
pub enum SocketType {
    /// Connect to `vm-instance-rot` as a client on a unix domain socket
    Unix {
        // path to unix socket file
        sock: PathBuf,
    },
    /// Connect to `vm-instance-rot` as a client on a vsock
    Vsock {
        // port to listen on
        #[clap(default_value_t = 1024)]
        port: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Attest {
        /// The root certificate(s) used for verifying cert chains from the RoT
        #[clap(long)]
        root_cert: Option<PathBuf>,

        #[clap(long, default_value_t = false)]
        self_signed: bool,

        /// Reference integrity measurements in CoRIM documents that identify the
        /// various software components that we trust
        #[clap(long)]
        reference_measurements: Vec<PathBuf>,

        /// Reference integrity measurements in a JSON structure that identify the
        /// expected UUID & boot disk digest
        #[clap(long)]
        vm_instance_cfg: PathBuf,

        #[command(subcommand)]
        backend: Backend,
    },
    Attest2 {
        /// The root certificate(s) used for verifying cert chains from the
        /// Helios RoT
        #[clap(long)]
        helios_root_cert: PathBuf,

        /// The root certificate(s) used for verifying cert chains from the
        /// Oxide RoT
        #[clap(long)]
        oxide_root_cert: Option<PathBuf>,

        #[clap(long, default_value_t = false)]
        self_signed: bool,

        /// Reference integrity measurements in CoRIM documents that identify the
        /// various software components that we trust
        #[clap(long)]
        reference_measurements: Vec<PathBuf>,

        /// Reference integrity measurements in a JSON structure that identify the
        /// expected UUID & boot disk digest
        #[clap(long)]
        vm_instance_cfg: PathBuf,

        #[command(subcommand)]
        backend: Backend,
    },
}

#[derive(Debug, Subcommand)]
pub enum Backend {
    /// Connect to the `vm-instance-rot` as a client
    VmInstanceRot {
        #[command(subcommand)]
        socket_type: SocketType,
    },
    /// Connect to the `vm-instnace` over TCP
    VmInstance { address: String },
}

/// the appraiser challenges the VM instance by sending it a Nonce. It gets
/// back an attestation from the platform. It then uses the artifacts provided
/// to appraise the attestation.
#[derive(Debug, Parser)]
#[clap(author, version, about, long_about = None)]
struct Args {
    /// Dump debug output
    #[command(flatten)]
    verbose: Verbosity<InfoLevel>,

    /// Dump intermediate artifacts to this directory
    #[clap(long)]
    work_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

fn appraise_platform_attestation(
    attestation: &vm_attest::types_v1::VmInstanceAttestation,
    qualifying_data: &QualifyingData,
    root_certs: Option<&[Certificate]>,
    rims: &dice_verifier::oxide_rot::ReferenceMeasurements,
    instance_rim: &VmInstanceConf,
) -> Result<()> {
    use vm_attest::types_v1::RotType;

    let mut cert_chain_pem = Vec::new();
    for cert in &attestation.cert_chain {
        cert_chain_pem
            .push(Certificate::from_der(cert).context("certificate from DER")?);
    }
    let cert_chain_pem = cert_chain_pem;
    let verified_root =
        dice_verifier::verify_cert_chain(&cert_chain_pem, root_certs)
            .context("verify cert chain")?;
    let cn = get_cert_cn(verified_root);
    let cn = cn.ok_or(anyhow!("No CN in cert chain root"))?;
    info!("cert chain verified against root with CN: {cn}");

    // The qualifying data provided to this function must be the qualifying
    // data passed from the vm instance down to the vm instance RoT. This means
    // the nonce generated by the challenger / appraiser has already been
    // combined with the data produced by the vm instance.
    //
    // So we must calculate the qualifying data produced byn the vm instance
    // RoT by combining the provided qualifying data w/ the serialized log
    // for the vm instance:
    let mut qdata = Sha256::new();
    for log in &attestation.measurement_logs {
        match log.rot {
            RotType::OxideInstance => qdata.update(&log.data),
            _ => continue,
        }
    }
    qdata.update(qualifying_data);

    // smuggle this data into the `verify_attestation` function in the
    // `oxide_rot::QualifyingData` type
    let qualifying_data = oxide_rot::QualifyingData::Q32(attest_data::Array(
        qdata.finalize().into(),
    ));

    // get the log from the Oxide platform RoT
    let oxlog = attestation
        .measurement_logs
        .iter()
        .find(|&log| log.rot == RotType::OxidePlatform);

    // put log in the form expected by the `verify_attestation` function
    let (log, _): (oxide_rot::Log, _) = if let Some(oxlog) = oxlog {
        hubpack::deserialize(&oxlog.data)
            .context("hubpack deserialize platform RoT log")?
    } else {
        return Err(anyhow!("no measurement log for Oxide Platform RoT"));
    };

    let (ox_attest, _): (oxide_rot::Attestation, _) =
        hubpack::deserialize(&attestation.attestation)?;

    dice_verifier::oxide_rot::verify_attestation(
        &cert_chain_pem[0],
        &ox_attest,
        &log,
        &qualifying_data,
    )
    .context("verify attestation")?;

    info!("attestation verified");

    // appraise logs
    for log in &attestation.measurement_logs {
        use dice_verifier::oxide_rot::MeasurementSet;

        match log.rot {
            RotType::OxidePlatform => {
                // use dice-verifier crate to use the RIMs to appraise the
                // log from the OxidePlatform RoT
                let (log, _): (oxide_rot::Log, _) =
                    hubpack::deserialize(&log.data)?;
                let measurements =
                    MeasurementSet::from_artifacts(&cert_chain_pem, &log)
                        .context("measurement set from artifacts")?;

                dice_verifier::oxide_rot::verify_measurements(
                    &measurements,
                    rims,
                )?;
                info!("measurement log from Oxide Platform RoT appraised");
            }
            RotType::OxideInstance => {
                // compare log / config description from the OxideInstance
                // RoT to the reference from the config reference
                let instance_cfg =
                    str::from_utf8(&log.data).context("string from UTF8")?;
                let instance_cfg: VmInstanceConf =
                    serde_json::from_str(instance_cfg)
                        .context("VmInstanceConf from JSON")?;

                info!("comparing reference vm instance cfg: {instance_rim:?}");
                info!(
                    "to vm instance cfg from VmInstanceRot: {instance_cfg:?}"
                );
                if *instance_rim != instance_cfg {
                    return Err(anyhow!(
                        "Vm Instance Conf verification failed"
                    ));
                }
                info!("metadata from Oxide VM Instance RoT appraised");
            }
        }
    }

    Ok(())
}

fn appraise_attested_data(
    attested_data: &AttestedData,
    qdata: &QualifyingData,
    root_certs: Option<&[Certificate]>,
    rims: &dice_verifier::oxide_rot::ReferenceMeasurements,
    instance_rim: &VmInstanceConf,
) -> Result<()> {
    // reconstruct the qualifying data created by the vm instance
    let mut qdata_new = Sha256::new();
    qdata_new.update(qdata);
    qdata_new.update(&attested_data.data);
    let qdata =
        QualifyingData::from(Into::<[u8; 32]>::into(qdata_new.finalize()));

    // do appraisal
    appraise_platform_attestation(
        &attested_data.attestation,
        &qdata,
        root_certs,
        rims,
        instance_rim,
    )
    .context("appraise platform attestation")
}

fn appraise_attested_data2(
    attested_data: &AttestedData2,
    qdata: &QualifyingData,
    helios_root_certs: &[Certificate],
    oxide_root_certs: Option<&[Certificate]>,
    rims: &dice_verifier::oxide_rot::ReferenceMeasurements,
    instance_rim: &VmInstanceConf,
) -> Result<()> {
    // reconstruct the qualifying data created by the vm instance
    let mut qdata_new = Sha256::new();
    qdata_new.update(qdata);
    qdata_new.update(&attested_data.data);
    let qdata =
        QualifyingData::from(Into::<[u8; 32]>::into(qdata_new.finalize()));

    // do appraisal
    appraise_platform_attestation2(
        &attested_data.attestation,
        &qdata,
        helios_root_certs,
        oxide_root_certs,
        rims,
        instance_rim,
    )
    .context("appraise platform attestation")
}

fn appraise_platform_attestation2(
    _attestation: &vm_attest::types_v2::VmInstanceAttestation,
    _qualifying_data: &QualifyingData,
    _helios_root_certs: &[Certificate],
    _oxide_root_certs: Option<&[Certificate]>,
    _rims: &dice_verifier::oxide_rot::ReferenceMeasurements,
    _instance_rim: &VmInstanceConf,
) -> Result<()> {
    todo!("appraise_platform_attestation2");
}

fn main() -> Result<()> {
    let args = Args::parse();

    env_logger::Builder::new()
        .filter_level(args.verbose.log_level_filter())
        .init();

    if let Some(ref w) = args.work_dir {
        info!("got --work-dir: {}", w.display());
        if !w.exists() {
            return Err(anyhow!("work-dir doesn't exist: {}", w.display()));
        }
        if !w.is_dir() {
            return Err(anyhow!("work-dir isn't a directory: {}", w.display()));
        }
    }

    // generate nonce in QualifyingData
    let qdata = QualifyingData::from_platform_rng()
        .context("qualifying data from platform RNG")?;

    // save qualifying data to work-dir if provided
    if let Some(ref w) = args.work_dir {
        let path = w.join("nonce.json");
        let json =
            serde_json::to_string(&qdata).context("qualifying data to JSON")?;
        fs::write(&path, json.as_bytes())
            .context("write qualifying data JSON to disk")?;
    }

    match &args.command {
        Command::Attest {
            root_cert,
            self_signed,
            reference_measurements,
            vm_instance_cfg,
            backend,
        } => {
            // load the provided root certs
            let root_certs = match root_cert {
                Some(path) => {
                    let root_cert = fs::read(path).with_context(|| {
                        format!("read file: {}", path.display())
                    })?;
                    Some(Certificate::load_pem_chain(&root_cert).context(
                        "failed to load certs from the provided file",
                    )?)
                }
                None => {
                    if !self_signed {
                        return Err(anyhow!(
                            "No root cert, `--self-signed` must be explicit"
                        ));
                    } else {
                        None
                    }
                }
            };
            debug!("loaded root certs: {:?}", root_certs);

            // construct a `VmInstanceConf` from test data
            // this is our reference for appraising the log produced by the
            // `RotType::OxideInstance`
            let instance_rim = fs::read_to_string(vm_instance_cfg)
                .context("read ATTEST_INSTANCE_LOG to string")?;
            let instance_rim: VmInstanceConf =
                serde_json::from_str(&instance_rim)
                    .context("parse JSON from rim for instance RoT log")?;

            // load reference integrity measurements from CORIMs
            let mut corims = Vec::new();
            for corim in reference_measurements {
                let corim = Corim::from_file(corim).with_context(|| {
                    format!("loading CORIM from: {}", corim.display())
                })?;
                corims.push(corim);
            }
            let oxide_rim =
                dice_verifier::oxide_rot::ReferenceMeasurements::try_from(
                    corims.as_slice(),
                )
                .context("Reference measurements from CORIMs")?;
            debug!("loaded reference integrity measurements");

            match backend {
                Backend::VmInstanceRot { socket_type } => {
                    let attestation = match socket_type {
                        SocketType::Unix { sock } => {
                            let stream = UnixStream::connect(sock)
                                .context("connect to domain socket")?;
                            debug!("connected to VmInstanceRotServer socket");
                            let vm_instance_rot =
                                VmInstanceRotSocketClient::new(stream);
                            vm_instance_rot.attest(&qdata).context(
                                "attest over stream socket to VmInstanceRot",
                            )?
                        }
                        SocketType::Vsock { port } => {
                            let addr = VsockAddr::new(VMADDR_CID_HOST, *port);
                            let stream = VsockStream::connect(&addr)
                                .context("vsock stream connect")?;
                            let vm_instance_rot =
                                VmInstanceRotVsockClient::new(stream);
                            vm_instance_rot
                                .attest(&qdata)
                                .context("attest over vsock to VmInstanceRot")?
                        }
                    };

                    if let Some(ref w) = args.work_dir {
                        let path = w.join("attestation.json");
                        let json = serde_json::to_string(&attestation)
                            .context("qualifying data to JSON")?;
                        fs::write(&path, json.as_bytes()).context(
                            "write instance attestation JSON to disk",
                        )?;
                    }

                    // do appraisal
                    appraise_platform_attestation(
                        &attestation,
                        &qdata,
                        root_certs.as_deref(),
                        &oxide_rim,
                        &instance_rim,
                    )
                    .context("appraise platform attestation")?;
                    info!("attestation appraised successfully");
                }
                Backend::VmInstance { address } => {
                    let stream =
                        TcpStream::connect(address).with_context(|| {
                            format!("tcp stream connect: {}", address)
                        })?;
                    debug!("connected to server: {}", address);

                    let mut vm_instance = VmInstanceTcp::new(stream);
                    let attested_data = vm_instance
                        .attest_data(&qdata)
                        .context("attest_data to VmInstance")?;

                    if let Some(ref w) = args.work_dir {
                        let path = w.join("attested_data.json");
                        let json = serde_json::to_string(&attested_data)
                            .context("qualifying data to JSON")?;
                        fs::write(&path, json.as_bytes())
                            .context("write attested data JSON to disk")?;
                    }

                    appraise_attested_data(
                        &attested_data,
                        &qdata,
                        root_certs.as_deref(),
                        &oxide_rim,
                        &instance_rim,
                    )
                    .context("appraise platform attestation")?;
                    info!("attestation appraised successfully");
                }
            }
        }
        Command::Attest2 {
            helios_root_cert,
            oxide_root_cert,
            self_signed,
            reference_measurements,
            vm_instance_cfg,
            backend,
        } => {
            let helios_root_certs =
                fs::read(helios_root_cert).with_context(|| {
                    format!("read file: {}", helios_root_cert.display())
                })?;
            let helios_root_certs =
                Certificate::load_pem_chain(&helios_root_certs)
                    .context("failed to load certs from the provided file")?;
            debug!("loaded root certs: {:?}", helios_root_certs);

            let oxide_root_certs = match oxide_root_cert {
                Some(path) => {
                    let root_cert = fs::read(path).with_context(|| {
                        format!("read file: {}", path.display())
                    })?;
                    Some(Certificate::load_pem_chain(&root_cert).context(
                        "failed to load certs from the provided file",
                    )?)
                }
                None => {
                    if !self_signed {
                        return Err(anyhow!(
                            "No root cert, `--self-signed` must be explicit"
                        ));
                    } else {
                        None
                    }
                }
            };
            debug!("loaded root certs: {:?}", oxide_root_certs);

            // construct a `VmInstanceConf` from test data
            // this is our reference for appraising the log produced by the
            // `RotType::OxideInstance`
            let instance_rim = fs::read_to_string(vm_instance_cfg)
                .context("read ATTEST_INSTANCE_LOG to string")?;
            let instance_rim: VmInstanceConf =
                serde_json::from_str(&instance_rim)
                    .context("parse JSON from rim for instance RoT log")?;

            // load reference integrity measurements from CORIMs
            let mut corims = Vec::new();
            for corim in reference_measurements {
                let corim = Corim::from_file(corim).with_context(|| {
                    format!("loading CORIM from: {}", corim.display())
                })?;
                corims.push(corim);
            }
            let oxide_rim =
                dice_verifier::oxide_rot::ReferenceMeasurements::try_from(
                    corims.as_slice(),
                )
                .context("Reference measurements from CORIMs")?;
            debug!("loaded reference integrity measurements");

            match backend {
                Backend::VmInstanceRot { socket_type } => {
                    let attestation = match socket_type {
                        SocketType::Unix { sock } => {
                            let stream = UnixStream::connect(sock)
                                .context("connect to domain socket")?;
                            debug!("connected to VmInstanceRotServer socket");
                            let vm_instance_rot =
                                VmInstanceRotSocketClient::new(stream);
                            vm_instance_rot.attest2(&qdata).context(
                                "attest over stream socket to VmInstanceRot",
                            )?
                        }
                        SocketType::Vsock { port } => {
                            let addr = VsockAddr::new(VMADDR_CID_HOST, *port);
                            let stream = VsockStream::connect(&addr)
                                .context("vsock stream connect")?;
                            let vm_instance_rot =
                                VmInstanceRotVsockClient::new(stream);
                            vm_instance_rot
                                .attest2(&qdata)
                                .context("attest over vsock to VmInstanceRot")?
                        }
                    };

                    if let Some(ref w) = args.work_dir {
                        let path = w.join("vm-instance-attestation2.json");
                        let json = serde_json::to_string(&attestation)
                            .context("qualifying data to JSON")?;
                        fs::write(&path, json.as_bytes()).context(
                            "write instance attestation JSON to disk",
                        )?;
                    }

                    // do appraisal
                    appraise_platform_attestation2(
                        &attestation,
                        &qdata,
                        &helios_root_certs,
                        oxide_root_certs.as_deref(),
                        &oxide_rim,
                        &instance_rim,
                    )
                    .context("appraise platform attestation")?;
                    info!("attestation appraised successfully");
                }
                Backend::VmInstance { address } => {
                    let stream =
                        TcpStream::connect(address).with_context(|| {
                            format!("tcp stream connect: {}", address)
                        })?;
                    debug!("connected to server: {}", address);

                    let mut vm_instance = VmInstanceTcp::new(stream);
                    let attested_data = vm_instance
                        .attest_data2(&qdata)
                        .context("attest_data to VmInstance")?;

                    if let Some(ref w) = args.work_dir {
                        let path = w.join("attested_data2.json");
                        let json = serde_json::to_string(&attested_data)
                            .context("qualifying data to JSON")?;
                        fs::write(&path, json.as_bytes())
                            .context("write attested data JSON to disk")?;
                    }
                    // reconstruct the qualifying data created by the vm instance
                    let mut qdata_new = Sha256::new();
                    qdata_new.update(qdata);
                    qdata_new.update(&attested_data.data);
                    let qdata = QualifyingData::from(Into::<[u8; 32]>::into(
                        qdata_new.finalize(),
                    ));

                    // do appraisal
                    appraise_attested_data2(
                        &attested_data,
                        &qdata,
                        &helios_root_certs,
                        oxide_root_certs.as_deref(),
                        &oxide_rim,
                        &instance_rim,
                    )
                    .context("appraise platform attestation")?;
                    info!(
                        "attested data appraised successfully: {:?}",
                        attested_data.data
                    );
                }
            }
        }
    }

    Ok(())
}
