use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::EmbedError;
use crate::embedder::remaining;

#[derive(Debug)]
struct LoopbackResolver(ResolvedSocketAddrs);

impl Resolver for LoopbackResolver {
    fn resolve(
        &self,
        _: &Uri,
        _: &Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        Ok(self.0.clone())
    }
}

/// Validate a plain-HTTP loopback base URL and endpoint path, returning a proxy-free,
/// redirect-free `ureq::Agent` pinned to resolved loopback socket addresses.
///
/// `localhost` is mapped directly to `127.0.0.1` and `[::1]` without consulting DNS.
pub(crate) fn build_loopback_endpoint(
    base_url: &str,
    endpoint_path: &str,
    service_name: &str,
) -> Result<(ureq::Agent, Uri), EmbedError> {
    let invalid_url =
        || EmbedError::Config(format!("{service_name} requires a plain HTTP loopback URL"));
    if !endpoint_path.starts_with('/')
        || endpoint_path.contains('?')
        || endpoint_path.contains('#')
        || endpoint_path.contains('@')
    {
        return Err(invalid_url());
    }
    let uri: Uri = base_url.parse().map_err(|_| invalid_url())?;
    let authority = uri.authority().ok_or_else(invalid_url)?;
    if uri.scheme_str() != Some("http") || uri.query().is_some() || authority.as_str().contains('@')
    {
        return Err(invalid_url());
    }

    let mut resolver = LoopbackResolver(ResolvedSocketAddrs::from_fn(|_| {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 80))
    }));
    let host = authority.host();
    let port = authority.port_u16().unwrap_or(80);
    if host.eq_ignore_ascii_case("localhost") {
        resolver
            .0
            .push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        resolver
            .0
            .push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
    } else {
        let ip: IpAddr = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| invalid_url())?;
        if !ip.is_loopback() {
            return Err(invalid_url());
        }
        resolver.0.push(SocketAddr::new(ip, port));
    }

    let endpoint = format!(
        "http://{}{}{}",
        authority,
        uri.path().trim_end_matches('/'),
        endpoint_path
    )
    .parse()
    .map_err(|_| invalid_url())?;
    let http_config = Config::builder().proxy(None).max_redirects(0).build();
    let agent = ureq::Agent::with_parts(http_config, DefaultConnector::default(), resolver);
    Ok((agent, endpoint))
}

/// Send a JSON POST request within `deadline` and read at most `limit` bytes of the response body.
pub(crate) fn post_json(
    agent: &ureq::Agent,
    endpoint: &Uri,
    body: Vec<u8>,
    limit: u64,
    deadline: Option<Instant>,
    status_error: impl Fn(u16) -> EmbedError,
) -> Result<Vec<u8>, EmbedError> {
    let mut response = agent
        .post(endpoint.clone())
        .header("Content-Type", "application/json")
        .config()
        .timeout_global(remaining(deadline)?)
        .build()
        .send(body)
        .map_err(|error| map_http_error(error, &status_error))?;
    if !response.status().is_success() {
        return Err(status_error(response.status().as_u16()));
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|error| map_http_error(error, &status_error))?;
    remaining(deadline)?;
    Ok(bytes)
}

pub(crate) fn map_http_error(
    error: ureq::Error,
    status_error: &impl Fn(u16) -> EmbedError,
) -> EmbedError {
    if let ureq::Error::StatusCode(status) = error {
        return status_error(status);
    }
    if matches!(error, ureq::Error::Timeout(_))
        || matches!(&error, ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut)
    {
        return EmbedError::Timeout;
    }
    EmbedError::Http(error.to_string())
}
