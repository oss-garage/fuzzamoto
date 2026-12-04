// Schemas are verbatim copies: schema/*.capnp from Bitcoin Core's src/ipc/capnp, and
// schema/mp/proxy.capnp from libmultiprocess's include/mp. Bitcoin Core imports it as
// "/mp/proxy.capnp", so "schema" is an import path; "/capnp/c++.capnp" comes from the
// capnp installation (libcapnp-dev).
fn main() {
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
