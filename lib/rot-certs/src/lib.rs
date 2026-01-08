// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#![cfg_attr(not(test), no_std)]

use dice_mfg_msgs::SizedBlob;
use hubpack::SerializedSize;
use serde::{Deserialize, Serialize};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

mod cert;
pub use crate::cert::{
    AliasCert, AliasCertBuilder, Cert, CertError, DeviceIdCert,
    DeviceIdCertBuilder, FwidCert, PersistIdSelfCertBuilder, SpMeasureCert,
    SpMeasureCertBuilder, TrustQuorumDheCert, TrustQuorumDheCertBuilder,
};
mod csr;
pub use crate::csr::{PersistIdCsr, PersistIdCsrBuilder};
mod alias_cert_tmpl;
mod deviceid_cert_tmpl;
mod persistid_cert_tmpl;
mod persistid_csr_tmpl;
mod spmeasure_cert_tmpl;
mod trust_quorum_dhe_cert_tmpl;

// TODO: Start CertSerialNumber from > 0. RFD 5280 4.1.2.2: must be positive
// integer (does not include 0).
#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, Default)]
pub struct CertSerialNumber(u8);

impl CertSerialNumber {
    pub fn new(csn: u8) -> Self {
        Self(csn)
    }

    pub fn next_num(&mut self) -> Self {
        let next = Self(self.0);
        self.0 += 1;

        next
    }
}

#[derive(Deserialize, Serialize, SerializedSize)]
pub struct PersistIdCert(pub SizedBlob);

#[derive(Deserialize, Serialize, SerializedSize)]
pub struct IntermediateCert(pub SizedBlob);
