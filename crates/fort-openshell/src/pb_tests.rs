//! The vendored protos compile into client and server stubs, and the descriptor set holds the
//! three services Fort uses (build-plan M01i acceptance).

use prost_reflect::DescriptorPool;

use super::pb;

#[test]
fn descriptor_set_holds_the_services_fort_uses() {
    let pool = DescriptorPool::decode(pb::DESCRIPTOR).unwrap();
    for service in [
        "openshell.middleware.v1.SupervisorMiddleware",
        "openshell.gateway_interceptor.v1.GatewayInterceptor",
        "openshell.v1.OpenShell",
    ] {
        assert!(
            pool.get_service_by_name(service).is_some(),
            "{service} missing from the descriptor set"
        );
    }
}

#[test]
fn stubs_are_generated_for_each_side() {
    // Fort is the gateway's client and the middleware's and interceptor's server.
    let _client = std::any::type_name::<
        pb::openshell::v1::open_shell_client::OpenShellClient<tonic::transport::Channel>,
    >();
    let _middleware = std::any::type_name::<
        pb::openshell::middleware::v1::supervisor_middleware_server::SupervisorMiddlewareServer<()>,
    >();
    let _interceptor = std::any::type_name::<
        pb::openshell::gateway_interceptor::v1::gateway_interceptor_server::GatewayInterceptorServer<()>,
    >();
}
