use std::sync::LazyLock;
use tokio::sync::Mutex;

use shekyl_address::{Network, ShekylAddress, PQC_PAYLOAD_LEN};

// shekyl-rpc-client defines the `Rpc` trait but ships no transport; testing it
// there would need this crate, a cyclical dependency. So the trait is exercised
// here, implicitly testing the hyper transport this crate provides.
use shekyl_rpc_transport::*;

/// Mainnet default HTTP RPC port (`config::RPC_DEFAULT_PORT` / 11029 in shekyl-core). Use `--rpc-login`
/// when testing against a daemon that requires auth.
const DAEMON_RPC_URL: &str = "http://127.0.0.1:11029";

static SEQUENTIAL: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Encoded mainnet address for `generate_blocks` (`Rpc` takes the wire string).
static SAMPLE_MAINNET_ADDR: LazyLock<String> = LazyLock::new(|| {
    ShekylAddress::new(
        Network::Mainnet,
        [0xaa; 32],
        [0xbb; 32],
        [0xee; 48],
        [0xa5; shekyl_address::CLAIM_ANCHOR_LEN],
        vec![0xcc; PQC_PAYLOAD_LEN],
    )
    .encode()
    .expect("encode sample mainnet address")
});

#[tokio::test]
#[ignore = "requires a shekyld HTTP RPC at 127.0.0.1:11029 (default mainnet); run with: cargo test -p shekyl-rpc-transport --test tests -- --ignored"]
async fn test_rpc() {
    use shekyl_rpc_client::Rpc;

    let guard = SEQUENTIAL.lock().await;

    let rpc = HttpRpc::new(DAEMON_RPC_URL.to_string()).unwrap();

    {
        // Block-metadata routes that survive the oxide block/tx serializer removal
        // (un-vendor slice 1): block *fetch* (`get_block`/`get_block_by_number`,
        // returning the parsed oxide `Block`) is retired — the canonical block parse
        // lives in `shekyl-wire`, fetched from raw bytes. `get_block_hash` /
        // `get_height` remain and are smoked here.
        let chain = rpc.get_height().await.unwrap();
        let prior = usize::try_from(chain.tip().expect("non-empty chain").to_raw())
            .expect("block height fits usize");
        // There should be a block just prior; its hash route resolves.
        rpc.get_block_hash(prior).await.unwrap();
    }

    // Test generate_blocks, cross-checking the returned hashes against `get_block_hash`.
    for amount_of_blocks in [1, 5] {
        let (blocks, count) = rpc
            .generate_blocks(SAMPLE_MAINNET_ADDR.as_str(), amount_of_blocks)
            .await
            .unwrap();
        let chain = rpc.get_height().await.unwrap();
        let tip = usize::try_from(chain.tip().expect("non-empty chain").to_raw())
            .expect("block height fits usize");
        assert_eq!(count, chain);

        let mut actual_blocks = Vec::with_capacity(amount_of_blocks);
        for i in (tip + 1 - amount_of_blocks)..=tip {
            actual_blocks.push(rpc.get_block_hash(i).await.unwrap().to_bytes());
        }
        assert_eq!(blocks, actual_blocks);
    }

    drop(guard);
}
