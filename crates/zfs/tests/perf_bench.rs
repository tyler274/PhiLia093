//! Deterministic Zen 5 microbenchmark harness for `philia093-zfs`.
//! Run with: `cargo +1.99.1 test --release -p philia093-zfs --test perf_bench -- --ignored --nocapture`
#![forbid(unsafe_code)]

mod common;

use std::hint::black_box;
use std::time::Instant;

use common::{PoolTopology, build_populated_pool};
use elysia_zfs::{BlockDevice, Dva, SliceDevice, SnapshotInfo, VecDevice};
use philia093_zfs::{
    DatasetKey, MirrorVdev, ZfsUri, ZplFilesystem, collect_rollback_envs, join_zfs_path,
    normalize_zfs_path, open_pool_from_devices, parse_rebuild_generation, read_file_bytes,
};

fn median_us(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn bench(name: &str, mut f: impl FnMut()) {
    f();
    let mut samples = [0u128; 5];
    for s in &mut samples {
        let t0 = Instant::now();
        f();
        *s = t0.elapsed().as_micros();
    }
    println!(
        "{name}: median={} us (samples={samples:?})",
        median_us(&mut samples)
    );
}

#[test]
#[ignore = "Zen 5 performance benchmark; run explicitly in --release"]
fn bench_philia_zfs() {
    let raw_paths = [
        "\\EFI\\Linux\\elysia-kernel-6.18.efi",
        "//loader/./entries//elysia-gen-42.conf",
        "/boot/efi/EFI/philia/philiax64.efi",
        "\\System\\Volumes\\Data\\vmlinuz",
    ];
    let uris = [
        "zfs:rpool/ROOT/elysia@elysian-rebuild-gen-42:/\\loader\\entries\\elysia.conf",
        "zfs:rpool/ROOT/default:/EFI/Linux/elysia.efi",
    ];
    let mut snaps = Vec::with_capacity(512);
    for i in 0..512u64 {
        let name = if i % 4 == 0 {
            format!("autosnap_2026-12-25_00:{:02}:00_hourly", i % 60)
        } else {
            format!("elysian-rebuild-gen-{}", (i * 37) % 250)
        };
        snaps.push(SnapshotInfo {
            name,
            dataset_obj: 100 + i,
            creation_txg: 1000 + i,
            creation_time: 1_700_000_000 + i,
            guid: 5000 + i,
            referenced_bytes: 0,
            unique_bytes: 0,
        });
    }

    let dev_len = elysia_zfs::VDEV_LABEL_START_SIZE as usize + 64 * 1024;
    let bad = vec![0xAAu8; dev_len];
    let good = vec![0x55u8; dev_len];
    let mirror = MirrorVdev::new(vec![
        SliceDevice::new(&bad),
        SliceDevice::new(&bad),
        SliceDevice::new(&good),
    ])
    .expect("mirror should open");
    let dva = Dva::from_fields(0, 0, 4096, false);

    // Real populated ZFS pool with 64 KiB payload for end-to-end read benchmark.
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 73 + 11) & 0xff) as u8)
        .collect();
    let disks = build_populated_pool(
        "rpool",
        PoolTopology::Single,
        true,
        &[
            (
                "/loader/entries/elysia.conf",
                b"title Elysia\nlinux /vmlinuz\n",
            ),
            ("/EFI/Linux/kernel.bin", &payload),
        ],
        None,
    );
    let pool = open_pool_from_devices("rpool", vec![VecDevice::new(disks[0].clone())])
        .expect("pool should open");
    let opened = pool
        .open_dataset("rpool", DatasetKey::None)
        .expect("open dataset");
    let zpl = ZplFilesystem::open(pool.device(), &opened).expect("mount ZPL");

    bench("zfs_normalize_path_x100k", || {
        for _ in 0..25_000 {
            for p in raw_paths {
                black_box(normalize_zfs_path(black_box(p)).len());
            }
        }
    });

    bench("zfs_join_path_x100k", || {
        for _ in 0..50_000 {
            black_box(
                join_zfs_path(black_box("\\loader\\entries"), black_box("elysia.conf")).len(),
            );
            black_box(join_zfs_path(black_box("/EFI/Linux"), black_box("elysia.efi")).len());
        }
    });

    bench("zfs_uri_parse_x50k", || {
        for _ in 0..25_000 {
            for u in uris {
                let parsed = ZfsUri::parse(black_box(u)).expect("scheme").expect("valid");
                black_box(parsed.path().len());
            }
        }
    });

    bench("zfs_parse_rebuild_gen_x200k", || {
        for _ in 0..200_000 {
            black_box(parse_rebuild_generation(black_box(
                "elysian-rebuild-gen-123456",
            )));
        }
    });

    bench("zfs_collect_rollback_envs_512_x500", || {
        for _ in 0..500 {
            let envs = collect_rollback_envs(
                black_box("rpool"),
                black_box(Some("ROOT/elysia")),
                black_box(&snaps),
                64,
            );
            black_box(envs.len());
        }
    });

    bench("zfs_mirror_failover_3way_16k_x5k", || {
        for _ in 0..5_000 {
            let data = mirror
                .read_dva_validated(black_box(&dva), 16 * 1024, &mut |b| b[0] == 0x55)
                .expect("validated")
                .expect("failover");
            black_box(data[0]);
        }
    });

    bench("zfs_pool_read_64k_x100", || {
        for _ in 0..100 {
            let got = read_file_bytes(black_box(&zpl), black_box("/EFI/Linux/kernel.bin"))
                .expect("read 64k");
            black_box(got.len());
        }
    });
}
