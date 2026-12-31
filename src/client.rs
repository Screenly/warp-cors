use std::sync::Arc;

use log::trace;
use reqwest::{redirect, Client};
use warp::http::request::Parts;
use warp::hyper::{self, Body, Response};

use crate::error;
use crate::ssrf;

pub type Request = hyper::Request<Body>;

#[derive(Clone)]
pub(crate) struct HttpsClient {
    client: Client,
}

impl HttpsClient {
    pub(crate) fn new() -> Self {
        let client = Client::builder()
            // Following a redirect would let a public host bounce the proxy at
            // this device on a hop the caller never named. The 3xx goes back to
            // the caller instead, for the browser to follow under its own rules.
            .redirect(redirect::Policy::none())
            // A proxy taken from the environment would resolve the target name
            // itself, at the far end, where nothing vets what it resolves to.
            // Nothing configures one for this process, and this keeps it that
            // way.
            .no_proxy()
            .dns_resolver(Arc::new(ssrf::PublicAddressResolver))
            .build()
            .expect("HTTP client should build");
        HttpsClient { client }
    }

    pub(crate) async fn request(&self, request: Request) -> Result<Response<Body>, error::Error> {
        let (parts, body) = request.into_parts();

        let Parts {
            method,
            uri,
            headers,
            ..
        } = parts;

        let url = reqwest::Url::parse(&uri.to_string())?;
        let body = reqwest::Body::wrap_stream(body);
        let request = self
            .client
            .request(to_reqwest_method(&method), url)
            .headers(to_reqwest_headers(&headers))
            .body(body)
            .build()?;

        trace!("Sending request");
        let response = self
            .client
            .execute(request)
            .await
            .map_err(error::from_client_error)?;
        trace!("Got response");

        let response_headers = response
            .headers()
            .iter()
            .filter(|(k, _)| k != &reqwest::header::SET_COOKIE);

        let mut builder = Response::builder();

        for (key, value) in response_headers {
            builder = builder.header(key.as_str(), value.as_bytes());
        }

        let response = builder
            .status(response.status().as_u16())
            .body(Body::wrap_stream(response.bytes_stream()))?;

        Ok(response)
    }
}

/// Convert a `warp`/`http` 0.2 method into the `http` 1.0 method used by `reqwest`.
fn to_reqwest_method(method: &warp::http::Method) -> reqwest::Method {
    reqwest::Method::from_bytes(method.as_str().as_bytes())
        .expect("a valid method is always a valid method")
}

/// Convert a `warp`/`http` 0.2 header map into the `http` 1.0 map used by `reqwest`.
fn to_reqwest_headers(headers: &warp::http::HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::with_capacity(headers.len());
    for (key, value) in headers {
        if let (Ok(key), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(key.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
        ) {
            out.append(key, value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn read_request_and_write_response(stream: &TcpStream, response: &[u8]) {
        let mut buffer = [0u8; 1024];
        loop {
            stream
                .readable()
                .await
                .expect("test socket should become readable");
            match stream.try_read(&mut buffer) {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("failed reading test request: {error}"),
            }
        }

        let mut written = 0;
        while written < response.len() {
            stream
                .writable()
                .await
                .expect("test socket should become writable");
            match stream.try_write(&response[written..]) {
                Ok(0) => panic!("test socket closed before response finished"),
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("failed writing test response: {error}"),
            }
        }
    }

    #[tokio::test]
    async fn https_client_request_when_hostname_resolves_to_device_should_return_blocked_target() {
        let client = HttpsClient::new();
        let request = hyper::Request::builder()
            .method("GET")
            .uri("http://localhost:1/api/v3/screens/")
            .body(Body::empty())
            .expect("test request should build");

        let refusal = client
            .request(request)
            .await
            .expect_err("a request resolving to this device must be refused");

        assert_eq!(refusal.status_code(), 403);
        assert_eq!(refusal.to_string(), "Target is an address of this device");
        assert!(matches!(refusal, error::Error::BlockedTarget(_)));
    }

    #[tokio::test]
    async fn https_client_request_when_upstream_redirects_to_loopback_should_return_redirect_without_following(
    ) {
        let trap_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("trap listener should bind");
        let trap_addr = trap_listener
            .local_addr()
            .expect("trap listener should have a local address");
        let trap_hit = Arc::new(AtomicBool::new(false));
        let trap_hit_for_server = Arc::clone(&trap_hit);
        let trap_task = tokio::spawn(async move {
            let (stream, _) = trap_listener
                .accept()
                .await
                .expect("trap listener should accept");
            trap_hit_for_server.store(true, Ordering::SeqCst);
            read_request_and_write_response(
                &stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret",
            )
            .await;
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("redirect listener should bind");
        let redirect_addr = redirect_listener
            .local_addr()
            .expect("redirect listener should have a local address");
        let redirect_location = format!("http://{trap_addr}/secret");
        let location_for_server = redirect_location.clone();
        let redirect_task = tokio::spawn(async move {
            let (stream, _) = redirect_listener
                .accept()
                .await
                .expect("redirect listener should accept a connection");
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location_for_server}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            read_request_and_write_response(&stream, response.as_bytes()).await;
        });

        let client = HttpsClient::new();
        let request = hyper::Request::builder()
            .method("GET")
            .uri(format!("http://{redirect_addr}/start"))
            .body(Body::empty())
            .expect("test request should build");

        let response = client
            .request(request)
            .await
            .expect("3xx response should be returned as-is");

        redirect_task
            .await
            .expect("redirect server task should finish");
        trap_task.abort();

        assert_eq!(response.status(), 302);
        assert_eq!(
            response
                .headers()
                .get("location")
                .expect("Location header should be preserved"),
            redirect_location.as_str()
        );
        assert!(!trap_hit.load(Ordering::SeqCst));
    }
}
