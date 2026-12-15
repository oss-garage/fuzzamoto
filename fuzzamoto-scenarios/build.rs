// Only the ipc-mining scenario uses the schemas, so they are compiled only with the `ipc`
// feature, and the other scenarios build without capnp installed.
//
// Schemas are verbatim copies, taken from Bitcoin Core master at commit
// 8889a69ded31f973111e9d02d9ea7b47f825f05b: schema/*.capnp from src/ipc/capnp, and
// schema/mp/proxy.capnp from src/ipc/libmultiprocess/include/mp. Bitcoin Core imports it as
// "/mp/proxy.capnp", so "schema" is an import path; "/capnp/c++.capnp" comes from the
// capnp installation (libcapnp-dev).
fn main() {
    #[cfg(feature = "ipc")]
    capnpc::CompilerCommand::new()
        .src_prefix("schema")
        .import_path("schema")
        .file("schema/mp/proxy.capnp")
        .file("schema/common.capnp")
        .file("schema/echo.capnp")
        .file("schema/init.capnp")
        .file("schema/mining.capnp")
        .file("schema/rpc.capnp")
        .run()
        .expect("compiling schema");
}
