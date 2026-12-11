# Provisioning

Run this command from the repository root.

    cargo run -p knx-provision -- \
        --target rp2040 \
        --serial 00FA0000000D \
        --fdsk 000102030405060708090a0b0c0d0e0f \
        --mac 0002FA00000D
