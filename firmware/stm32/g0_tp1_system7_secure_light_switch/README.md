# Provisioning

Run this command from the repository root.

    cargo run -p knx-provision -- \
        --target stm32g0b0re \
        --serial 00FA00000005 \
        --fdsk 000102030405060708090a0b0c0d0e0f
