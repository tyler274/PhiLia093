//! Integration smoke tests exercising the merged `M10f` pure-safe BLS modules
//! (`tuf_metadata` and `ofw_dt`) end to end.

#![forbid(unsafe_code)]

use philia093_bls::ofw_dt::{
    DEFAULT_MAX_HART_ID, OFW_FDT_HEADER_LEN, OFW_FDT_MAGIC, OfwDtError, PhysRegion,
    validate_ofw_chosen,
};
use philia093_bls::tuf_metadata::{
    TUF_KEY_ID_LEN, TUF_SHA256_LEN, TUF_SPEC_MAJOR, TufError, TufMetadataEnvelope, TufRole,
    TufRolePolicy, TufSignature, TufTargetEntry, verify_metadata_envelope,
    verify_snapshot_targets_pin, verify_target_artifact,
};

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_END: u32 = 0x0000_0009;

fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn build_ofw_dtb(rsv: &[(u64, u64)], props: &[(&str, &[u8])]) -> Vec<u8> {
    let mut struct_buf = Vec::new();
    let mut strings_buf = Vec::new();
    let mut intern = |name: &str| -> u32 {
        let off = strings_buf.len() as u32;
        strings_buf.extend_from_slice(name.as_bytes());
        strings_buf.push(0);
        off
    };

    struct_buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_buf.extend_from_slice(&[0, 0, 0, 0]);
    struct_buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    struct_buf.extend_from_slice(b"chosen\0");
    pad4(&mut struct_buf);
    for (name, val) in props {
        let nameoff = intern(name);
        struct_buf.extend_from_slice(&FDT_PROP.to_be_bytes());
        struct_buf.extend_from_slice(&(val.len() as u32).to_be_bytes());
        struct_buf.extend_from_slice(&nameoff.to_be_bytes());
        struct_buf.extend_from_slice(val);
        pad4(&mut struct_buf);
    }
    struct_buf.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    struct_buf.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    struct_buf.extend_from_slice(&FDT_END.to_be_bytes());

    let mut rsv_buf = Vec::new();
    for &(addr, size) in rsv {
        rsv_buf.extend_from_slice(&addr.to_be_bytes());
        rsv_buf.extend_from_slice(&size.to_be_bytes());
    }
    rsv_buf.extend_from_slice(&0u64.to_be_bytes());
    rsv_buf.extend_from_slice(&0u64.to_be_bytes());

    let off_mem_rsvmap = OFW_FDT_HEADER_LEN;
    let off_dt_struct = off_mem_rsvmap + rsv_buf.len();
    let off_dt_strings = off_dt_struct + struct_buf.len();
    let totalsize = off_dt_strings + strings_buf.len();

    let mut out = vec![0u8; totalsize];
    let hdr: [u32; 10] = [
        OFW_FDT_MAGIC,
        totalsize as u32,
        off_dt_struct as u32,
        off_dt_strings as u32,
        off_mem_rsvmap as u32,
        17,
        16,
        0,
        strings_buf.len() as u32,
        struct_buf.len() as u32,
    ];
    for (i, w) in hdr.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out[off_mem_rsvmap..off_dt_struct].copy_from_slice(&rsv_buf);
    out[off_dt_struct..off_dt_strings].copy_from_slice(&struct_buf);
    out[off_dt_strings..totalsize].copy_from_slice(&strings_buf);
    out
}

#[test]
fn tuf_root_to_target_chain_verifies_and_rejects_rollback() {
    let key1 = [0x11u8; TUF_KEY_ID_LEN];
    let key2 = [0x22u8; TUF_KEY_ID_LEN];
    let targets_digest = [0x55u8; TUF_SHA256_LEN];
    let artifact_digest = [0x99u8; TUF_SHA256_LEN];

    let policy = TufRolePolicy {
        threshold: 2,
        authorized_keys: vec![key1, key2],
    };
    let root_env = TufMetadataEnvelope {
        role: TufRole::Root,
        spec_major: TUF_SPEC_MAJOR,
        version: 4,
        expires_unix_secs: 5000,
        payload_digest: targets_digest,
        signatures: vec![
            TufSignature {
                key_id: key1,
                cryptographically_valid: true,
            },
            TufSignature {
                key_id: key2,
                cryptographically_valid: true,
            },
        ],
    };

    assert_eq!(
        verify_metadata_envelope(TufRole::Root, &policy, 3, None, 1000, &root_env),
        Ok(2)
    );
    assert_eq!(
        verify_metadata_envelope(TufRole::Root, &policy, 5, None, 1000, &root_env),
        Err(TufError::RollbackDetected)
    );
    assert_eq!(
        verify_snapshot_targets_pin(4, &targets_digest, 4, &targets_digest),
        Ok(())
    );

    let targets = [TufTargetEntry {
        path: String::from("EFI/Linux/elysia.efi"),
        length: 8192,
        sha256: artifact_digest,
    }];
    assert_eq!(
        verify_target_artifact(&targets, "EFI/Linux/elysia.efi", 8192, &artifact_digest),
        Ok(())
    );
    assert_eq!(
        verify_target_artifact(&targets, "EFI/../escape.efi", 8192, &artifact_digest),
        Err(TufError::TargetNotFound)
    );
}

#[test]
fn ofw_chosen_and_mem_rsvmap_integration_smoke() {
    let seed = [0xa5u8; 32];
    let dtb = build_ofw_dtb(
        &[(0x8000_0000, 0x20_0000)],
        &[
            ("boot-hartid", &0u32.to_be_bytes()),
            ("linux,initrd-start", &0x8400_0000u64.to_be_bytes()),
            ("linux,initrd-end", &0x8440_0000u64.to_be_bytes()),
            ("bootargs", b"console=ttyS0 earlycon\0"),
            ("rng-seed", &seed),
        ],
    );
    let (rsv, chosen) = validate_ofw_chosen(&dtb, true, DEFAULT_MAX_HART_ID).expect("valid dtb");
    assert_eq!(
        rsv,
        vec![PhysRegion {
            start: 0x8000_0000,
            size: 0x20_0000,
        }]
    );
    assert_eq!(chosen.boot_hart_id, Some(0));
    assert_eq!(chosen.rng_seed_len, Some(32));

    let bad = build_ofw_dtb(
        &[(0x8000_0000, 0x2000), (0x8000_1000, 0x2000)],
        &[("boot-hartid", &0u32.to_be_bytes())],
    );
    assert_eq!(
        validate_ofw_chosen(&bad, true, DEFAULT_MAX_HART_ID),
        Err(OfwDtError::OverlappingMemReserve)
    );
}

#[test]
fn ofw_chosen_rejects_excess_hart_id_and_invalid_initrd_and_seed() {
    let too_high_hart = DEFAULT_MAX_HART_ID.saturating_add(1);
    let dtb_hart = build_ofw_dtb(&[], &[("boot-hartid", &too_high_hart.to_be_bytes())]);
    assert_eq!(
        validate_ofw_chosen(&dtb_hart, true, DEFAULT_MAX_HART_ID),
        Err(OfwDtError::InvalidBootHartId)
    );

    let dtb_inverted_initrd = build_ofw_dtb(
        &[],
        &[
            ("boot-hartid", &0u32.to_be_bytes()),
            ("linux,initrd-start", &0x8440_0000u64.to_be_bytes()),
            ("linux,initrd-end", &0x8400_0000u64.to_be_bytes()),
        ],
    );
    assert_eq!(
        validate_ofw_chosen(&dtb_inverted_initrd, true, DEFAULT_MAX_HART_ID),
        Err(OfwDtError::InvalidInitrdRange)
    );

    let short_seed = [0x5au8; 8];
    let dtb_short_seed = build_ofw_dtb(
        &[],
        &[
            ("boot-hartid", &0u32.to_be_bytes()),
            ("rng-seed", &short_seed),
        ],
    );
    assert_eq!(
        validate_ofw_chosen(&dtb_short_seed, true, DEFAULT_MAX_HART_ID),
        Err(OfwDtError::InvalidRngSeedLen)
    );
}
