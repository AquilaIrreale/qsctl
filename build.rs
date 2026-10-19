fn main() -> std::io::Result<()> {
    prost_build::Config::new()
        .include_file("protos.rs")
        .compile_protos(
            &[
                "third_party/nearby/connections/implementation/proto/offline_wire_formats.proto",
                "third_party/nearby/sharing/proto/wire_format.proto",
            ],
            &["third_party/nearby"],
        )
}
