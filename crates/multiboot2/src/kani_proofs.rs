//! Zero-`kani::assume` bounded model checking proofs for `philia093-multiboot2`.

use super::*;

#[kani::proof]
fn kani_align_up_8_bounds_and_idempotence() {
    let x: usize = kani::any();
    if let Some(a) = align_up_8(x) {
        assert!(a >= x);
        assert_eq!(a & 7, 0);
        assert!(a - x < 8);
        assert_eq!(align_up_8(a), Some(a));
    } else {
        assert!(x > usize::MAX - 7);
    }
}

#[kani::proof]
fn kani_header_checksum_sound_and_tamper_rejecting() {
    let arch: u32 = kani::any();
    let len: u32 = kani::any();
    let csum = compute_header_checksum(HEADER_MAGIC, arch, len);
    assert!(verify_header_checksum(HEADER_MAGIC, arch, len, csum));

    let bit: u32 = kani::any();
    let mask = 1u32 << (bit & 31);
    assert!(!verify_header_checksum(
        HEADER_MAGIC,
        arch,
        len,
        csum ^ mask
    ));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_header_parser_non_vacuous_and_tamper_rejecting() {
    let mut img = [0u8; 40];
    let total = 32u32;
    let csum = compute_header_checksum(HEADER_MAGIC, 0, total);
    img[0..4].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
    img[4..8].copy_from_slice(&0u32.to_le_bytes());
    img[8..12].copy_from_slice(&total.to_le_bytes());
    img[12..16].copy_from_slice(&csum.to_le_bytes());
    // EFI boot services tag (type=7, size=8).
    img[16..18].copy_from_slice(&7u16.to_le_bytes());
    img[20..24].copy_from_slice(&8u32.to_le_bytes());
    // End tag (type=0, size=8).
    img[28..32].copy_from_slice(&8u32.to_le_bytes());

    let parsed = parse_header(&img[..32]);
    assert!(parsed.is_ok());
    let h = parsed.unwrap();
    assert!(h.keep_efi_boot_services);
    assert_eq!(h.header_length, 32);

    // Flipping any byte inside the checksum field must fail closed.
    let mut flip_idx = 0usize;
    while flip_idx < 4 {
        let mut tampered = img;
        tampered[12 + flip_idx] ^= 0x01;
        assert_eq!(
            parse_header(&tampered[..32]),
            Err(Multiboot2Error::InvalidChecksum)
        );
        flip_idx += 1;
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_boot_info_writer_alignment_and_roundtrip() {
    let mut buf = [0u8; 64];
    let lower: u32 = kani::any();
    let upper: u32 = kani::any();
    let base: u32 = kani::any();
    let mut w = BootInfoWriter::new(&mut buf).unwrap();
    w.push_basic_meminfo(lower, upper).unwrap();
    w.push_load_base_addr(base).unwrap();
    let total = w.finish().unwrap();
    assert_eq!(total & 7, 0);
    assert!(total <= buf.len());

    let (hdr, mut iter) = parse_boot_info(&buf[..total]).unwrap();
    assert_eq!(hdr.total_size, total);
    let t0 = iter.next().unwrap().unwrap();
    assert_eq!(t0.tag_type, BootInfoTagType::BasicMemInfo as u32);
    assert_eq!(t0.payload.len(), 8);
    let t1 = iter.next().unwrap().unwrap();
    assert_eq!(t1.tag_type, BootInfoTagType::LoadBaseAddr as u32);
    assert_eq!(t1.payload.len(), 4);
    let t_end = iter.next().unwrap().unwrap();
    assert_eq!(t_end.tag_type, BootInfoTagType::End as u32);
    assert!(iter.next().is_none());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_mmap_disjoint_symmetry_and_overlap_rejection() {
    let a_base: u64 = kani::any();
    let a_len: u64 = kani::any();
    let b_base: u64 = kani::any();
    let b_len: u64 = kani::any();
    let a = MmapEntry {
        base_addr: a_base,
        length: a_len,
        kind: MmapEntryKind::Available,
    };
    let b = MmapEntry {
        base_addr: b_base,
        length: b_len,
        kind: MmapEntryKind::Reserved,
    };
    let ab = validate_mmap_disjoint(&[a, b]);
    let ba = validate_mmap_disjoint(&[b, a]);
    assert_eq!(ab.is_ok(), ba.is_ok());

    if let (Some(a_end), Some(b_end)) = (a_base.checked_add(a_len), b_base.checked_add(b_len))
        && a_len > 0
        && b_len > 0
    {
        let overlaps = a_base < b_end && b_base < a_end;
        assert_eq!(ab.is_ok(), !overlaps);
    } else {
        assert!(ab.is_err());
    }
}

#[kani::proof]
fn kani_segment_page_range_overflow_free_and_aligned() {
    let phys_addr: u64 = kani::any();
    let mem_size: u64 = kani::any();
    let seg = LoadSegment {
        file_offset: 0,
        file_size: 0,
        phys_addr,
        mem_size,
    };
    if let Ok((ps, pe)) = seg.page_range() {
        assert!(phys_addr != 0 && mem_size != 0);
        assert_eq!(ps & (SEGMENT_PAGE_SIZE - 1), 0);
        assert_eq!(pe & (SEGMENT_PAGE_SIZE - 1), 0);
        assert!(ps <= phys_addr);
        assert!(pe >= phys_addr.checked_add(mem_size).unwrap());
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_segment_plan_rejects_overlap_and_bad_entry() {
    let a_phys: u64 = kani::any();
    let a_mem: u64 = kani::any();
    let b_phys: u64 = kani::any();
    let b_mem: u64 = kani::any();
    let entry: u64 = kani::any();
    let mut segs = [LoadSegment::EMPTY; MAX_LOAD_SEGMENTS];
    segs[0] = LoadSegment {
        file_offset: 0,
        file_size: 0,
        phys_addr: a_phys,
        mem_size: a_mem,
    };
    segs[1] = LoadSegment {
        file_offset: 0,
        file_size: 0,
        phys_addr: b_phys,
        mem_size: b_mem,
    };
    let plan = SegmentPlan {
        entry_phys: entry,
        segments: segs,
        count: 2,
    };
    if plan.validate(64).is_ok() {
        assert!(!page_ranges_overlap(a_phys, a_mem, b_phys, b_mem).unwrap());
        assert!(segs[0].contains_addr(entry) || segs[1].contains_addr(entry));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_copy_segment_checked_zeroes_bss_tail() {
    let img = [0x5Au8; 8];
    let file_off: usize = kani::any();
    let file_sz: usize = kani::any();
    let mem_sz: u64 = kani::any();
    let seg = LoadSegment {
        file_offset: file_off,
        file_size: file_sz,
        phys_addr: 0x10_0000,
        mem_size: mem_sz,
    };
    let mut dst = [0xFFu8; 8];
    if copy_segment_checked(&img, &seg, &mut dst).is_ok() {
        let mem_len = mem_sz as usize;
        assert!(file_off + file_sz <= img.len());
        assert!(mem_len >= file_sz && mem_len <= dst.len());
        let mut i = file_sz;
        while i < mem_len {
            assert_eq!(dst[i], 0);
            i += 1;
        }
    }
}
