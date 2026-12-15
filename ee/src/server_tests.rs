//! End-to-end tests of the Enterprise Edition's features, on the test server that the core's tests use.
//! Without GATE0_TEST_DATABASE_URL every test prints a notice and returns.

#[path = "../../tests/common/mod.rs"]
mod common;

use crate::EnterpriseEdition;
use crate::license::{EVERY_FEATURE, License, LicenseTerms};
use common::{
    REQUEST_TIMEOUT, UNCERTAIN_MARKER, approve_action, call_admin, compose_action_body,
    create_executor, create_operator_in_policy, poll_action, read_test_database_url, send,
    start_test_server_with_edition, submit_action,
};
use gate0_core::backend::{HttpRequest, send_http_request_on_blocking_thread};
use gate0_core::config::Config;
use gate0_core::extension::Extension;
use gate0_core::util::{encode_base64url, read_unix_seconds};
use http_body_util::Full;
use hyper::Response;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::net::TcpListener;

// The tests build the edition with license terms directly; the signature check has its own tests in `license`.
fn build_licensed_edition(config: &Config) -> Arc<dyn Extension> {
    let terms = LicenseTerms {
        license_id: "lic-test".to_string(),
        kid: "license-test".to_string(),
        customer: "the test suite".to_string(),
        features: vec![EVERY_FEATURE.to_string()],
        issued_at: read_unix_seconds(),
        expires_at: read_unix_seconds() + 3600,
    };
    Arc::new(
        EnterpriseEdition::build(config, License::Signed(terms))
            .expect("the licensed test edition must build"),
    )
}

fn build_unlicensed_edition(config: &Config) -> Arc<dyn Extension> {
    Arc::new(
        EnterpriseEdition::build(config, License::Missing)
            .expect("the unlicensed test edition must build"),
    )
}

struct FakeIdentityProvider {
    issuer: String,
    next_claims: Arc<std::sync::Mutex<Value>>,
}

async fn start_fake_identity_provider() -> FakeIdentityProvider {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the fake identity provider must bind");
    let issuer = format!(
        "http://{}",
        listener
            .local_addr()
            .expect("a bound listener has an address")
    );
    let random = SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &random,
    )
    .expect("a test signing key");
    let key_pair = Arc::new(
        ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &random,
        )
        .expect("the key loads"),
    );
    let point = ring::signature::KeyPair::public_key(key_pair.as_ref())
        .as_ref()
        .to_vec();
    let jwks = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "test-key", "x": encode_base64url(&point[1..33]), "y": encode_base64url(&point[33..65]) }] });
    let discovery = json!({ "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"), "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/jwks") });
    let next_claims = Arc::new(std::sync::Mutex::new(json!({})));
    let served_claims = next_claims.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (discovery, jwks, key_pair, served_claims) = (
                discovery.clone(),
                jwks.clone(),
                key_pair.clone(),
                served_claims.clone(),
            );
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let (discovery, jwks, key_pair, served_claims) = (
                        discovery.clone(),
                        jwks.clone(),
                        key_pair.clone(),
                        served_claims.clone(),
                    );
                    async move {
                        let answer = match request.uri().path() {
                            "/.well-known/openid-configuration" => discovery,
                            "/jwks" => jwks,
                            _ => {
                                let claims = served_claims
                                    .lock()
                                    .expect("the claims lock is never poisoned")
                                    .clone();
                                let signing_input = format!(
                                    "{}.{}",
                                    encode_base64url(br#"{"alg":"ES256","kid":"test-key"}"#),
                                    encode_base64url(claims.to_string().as_bytes())
                                );
                                let signature = key_pair
                                    .sign(&SystemRandom::new(), signing_input.as_bytes())
                                    .expect("signing works");
                                json!({ "id_token": format!("{signing_input}.{}", encode_base64url(signature.as_ref())), "token_type": "Bearer" })
                            }
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from(answer.to_string())))
                                .expect("a response builds"),
                        )
                    }
                });
                let _closed_is_fine = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    FakeIdentityProvider {
        issuer,
        next_claims,
    }
}

async fn send_get_without_redirects(url: String) -> (u16, String) {
    let response = send_http_request_on_blocking_thread(HttpRequest {
        method: "GET",
        url,
        headers: Vec::new(),
        body: Vec::new(),
        timeout: REQUEST_TIMEOUT,
    })
    .await
    .expect("gate0 must answer");
    (
        response.status,
        response
            .find_header("location")
            .unwrap_or_default()
            .to_string(),
    )
}

#[tokio::test]
async fn company_login_maps_a_verified_email_to_its_operator() {
    if read_test_database_url().is_none() {
        return;
    }
    let provider = start_fake_identity_provider().await;
    // The secret goes to the fake provider only; any variable present in the test environment will do.
    let oidc_section = format!(
        "[oidc]\nissuer = \"{}\"\nclient_id = \"gate0-test\"\nclient_secret_env = \"HOME\"\nredirect_url = \"http://127.0.0.1/login/oidc/callback\"\naccount_id = ACCOUNT\nallowed_email_domains = [\"example.com\"]\n",
        provider.issuer
    );
    let Some(probe_server) = start_test_server_with_edition("", build_licensed_edition).await
    else {
        return;
    };
    let session = call_admin(
        &probe_server,
        &probe_server.admin_token,
        "get_session",
        json!({}),
    )
    .await;
    call_admin(
        &probe_server,
        &probe_server.admin_token,
        "set_operator_email",
        json!({ "operator_id": session.body["operator_id"], "email": "Maya@Example.com" }),
    )
    .await;
    let oidc_section = oidc_section.replace("ACCOUNT", &probe_server.account_id.to_string());
    let Some(server) = start_test_server_with_edition(&oidc_section, build_licensed_edition).await
    else {
        return;
    };

    let options = send(
        "GET",
        format!("{}/login/options", server.base_url),
        "",
        Vec::new(),
    )
    .await;
    assert_eq!(
        options.body["oidc"], true,
        "a licensed server with an [oidc] section must offer company login: {}",
        options.body
    );

    let (status, location) =
        send_get_without_redirects(format!("{}/login/oidc", server.base_url)).await;
    assert!(
        status == 302 && location.starts_with(&format!("{}/authorize?", provider.issuer)),
        "the login must redirect to the provider: {status} {location}"
    );
    assert!(
        location.contains("code_challenge_method=S256"),
        "the login must use PKCE"
    );
    let read_parameter = |name: &str| {
        location
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .expect("the redirect carries the parameter")
            .to_string()
    };
    let (login_state, nonce) = (read_parameter("state"), read_parameter("nonce"));

    *provider
        .next_claims
        .lock()
        .expect("the claims lock is never poisoned") = json!({ "iss": provider.issuer, "aud": "gate0-test", "exp": read_unix_seconds() + 300, "nonce": nonce, "email": "maya@example.com", "email_verified": true });
    let (status, landing) = send_get_without_redirects(format!(
        "{}/login/oidc/callback?code=abc&state={login_state}",
        server.base_url
    ))
    .await;
    let session_token = landing
        .strip_prefix("/#login=")
        .unwrap_or_else(|| {
            panic!("the login must land on the panel with a session token: {status} {landing}")
        })
        .to_string();
    let signed_in = call_admin(&server, &session_token, "get_session", json!({})).await;
    assert_eq!(
        signed_in.body["operator_id"], session.body["operator_id"],
        "the session must belong to the operator with that email: {}",
        signed_in.body
    );

    let (replay_status, _) = send_get_without_redirects(format!(
        "{}/login/oidc/callback?code=abc&state={login_state}",
        server.base_url
    ))
    .await;
    assert_eq!(replay_status, 403, "a login state must work once");
}

#[tokio::test]
async fn without_a_license_company_login_is_off_and_says_why() {
    let oidc_section = "[oidc]\nissuer = \"https://login.example.com\"\nclient_id = \"gate0\"\nclient_secret_env = \"HOME\"\nredirect_url = \"https://gate0.example.com/login/oidc/callback\"\naccount_id = 1\n";
    let Some(server) = start_test_server_with_edition(oidc_section, build_unlicensed_edition).await
    else {
        return;
    };

    let edition = call_admin(&server, &server.admin_token, "get_edition", json!({})).await;
    assert_eq!(
        (&edition.body["edition"], &edition.body["license"]["state"]),
        (&json!("enterprise"), &json!("missing")),
        "an enterprise build without a license file must say the license is missing: {}",
        edition.body
    );
    let options = send(
        "GET",
        format!("{}/login/options", server.base_url),
        "",
        Vec::new(),
    )
    .await;
    assert_eq!(
        options.body["oidc"], false,
        "without a license the sign-in screen must not offer company login"
    );
    let login = send(
        "GET",
        format!("{}/login/oidc", server.base_url),
        "",
        Vec::new(),
    )
    .await;
    assert!(
        login.status == 403
            && login.body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("Enterprise")
            && login.body["fix"]
                .as_str()
                .unwrap_or_default()
                .contains("GATE0_LICENSE_FILE"),
        "an unlicensed feature must answer with what it is and how to turn it on: {}",
        login.body
    );
    let email = call_admin(
        &server,
        &server.admin_token,
        "set_operator_email",
        json!({ "operator_id": 1, "email": "maya@example.com" }),
    )
    .await;
    assert_eq!(
        email.status, 403,
        "an enterprise operation must be refused without a license: {}",
        email.body
    );

    let actor_token = create_executor(&server, "tactor", "exec1").await;
    let (_, _, answer) = submit_action(
        &server,
        &actor_token,
        compose_action_body(
            "db.query",
            json!({ "sql": "select 1" }),
            read_unix_seconds(),
        ),
    )
    .await;
    assert_eq!(
        (answer.status, &answer.body["allow"]),
        (200, &json!(true)),
        "the core's allow path must work without any license: {}",
        answer.body
    );
}

#[tokio::test]
async fn routes_send_tools_to_their_team() {
    let Some(server) = start_test_server_with_edition("", build_licensed_edition).await else {
        return;
    };
    let token = create_executor(&server, "tactor", "exec1").await;
    let mut operator_tokens = Vec::new();
    for name in ["fin", "eng"] {
        let created = create_operator_in_policy(&server, name, "reviewer").await;
        if name == "fin" {
            call_admin(
                &server,
                &server.admin_token,
                "set_operator_teams",
                json!({ "operator_id": created.body["operator_id"], "teams": ["finance"] }),
            )
            .await;
        }
        let operator_token = created.body["token"]
            .as_str()
            .expect("an operator token")
            .to_string();
        call_admin(&server, &operator_token, "get_session", json!({})).await;
        operator_tokens.push(operator_token);
    }
    let routed = call_admin(
        &server,
        &server.admin_token,
        "update_policy",
        json!({ "changes": { "routes": [{ "tools": ["payments.*"], "teams": ["finance"] }] } }),
    )
    .await;
    assert_eq!(
        routed.status, 200,
        "an admin must be able to set routes: {}",
        routed.body
    );

    let (_, _, pending) = submit_action(
        &server,
        &token,
        compose_action_body(
            "payments.refund",
            json!({ "note": UNCERTAIN_MARKER }),
            read_unix_seconds(),
        ),
    )
    .await;
    assert!(
        pending.body["retry_ms"].as_i64().unwrap_or(0) > 0,
        "the refund must wait for a human: {}",
        pending.body
    );
    let finance_lane = call_admin(
        &server,
        &operator_tokens[0],
        "list_queue",
        json!({ "lane": "mine" }),
    )
    .await;
    let engineering_lane = call_admin(
        &server,
        &operator_tokens[1],
        "list_queue",
        json!({ "lane": "mine" }),
    )
    .await;
    assert_eq!(
        finance_lane.body["actions"][0]["tool"],
        json!("payments.refund"),
        "the refund must go to the finance team: {}",
        finance_lane.body
    );
    assert_eq!(
        engineering_lane.body["actions"],
        json!([]),
        "other operators must not be assigned it"
    );
}

#[tokio::test]
async fn without_a_license_the_queue_is_the_shared_queue_of_the_core() {
    let Some(server) = start_test_server_with_edition("", build_unlicensed_edition).await else {
        return;
    };
    let token = create_executor(&server, "tactor", "exec1").await;
    call_admin(
        &server,
        &server.admin_token,
        "update_policy",
        json!({ "changes": { "routes": [{ "tools": ["payments.*"], "teams": ["finance"] }] } }),
    )
    .await;

    let (_, _, pending) = submit_action(
        &server,
        &token,
        compose_action_body(
            "payments.refund",
            json!({ "note": UNCERTAIN_MARKER }),
            read_unix_seconds(),
        ),
    )
    .await;
    assert!(
        pending.body["retry_ms"].as_i64().unwrap_or(0) > 0,
        "the refund must wait for a human: {}",
        pending.body
    );
    let my_lane = call_admin(
        &server,
        &server.admin_token,
        "list_queue",
        json!({ "lane": "mine" }),
    )
    .await;
    let shared_lane = call_admin(
        &server,
        &server.admin_token,
        "list_queue",
        json!({ "lane": "shared" }),
    )
    .await;
    assert_eq!(
        my_lane.body["actions"],
        json!([]),
        "without a license nobody must be assigned the action"
    );
    assert_eq!(
        shared_lane.body["actions"][0]["in_shared_queue"], true,
        "without a license the action must wait in the shared queue: {}",
        shared_lane.body
    );
    let teams = call_admin(
        &server,
        &server.admin_token,
        "set_operator_teams",
        json!({ "operator_id": 1, "teams": ["finance"] }),
    )
    .await;
    assert_eq!(
        teams.status, 403,
        "setting teams must be refused without a license: {}",
        teams.body
    );
}

#[tokio::test]
async fn decoys_look_real_are_never_signed_and_reveal_as_configured() {
    let Some(server) = start_test_server_with_edition("", build_licensed_edition).await else {
        return;
    };
    let executor_token = create_executor(&server, "tactor", "exec1").await;
    crate::decoys::plant_decoy(&server.state, server.account_id)
        .await
        .expect("a decoy must be planted");

    let queue = call_admin(
        &server,
        &server.admin_token,
        "list_queue",
        json!({ "lane": "pending" }),
    )
    .await;
    let card = queue.body["actions"][0].clone();
    let card_keys: Vec<String> = card
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    assert!(
        card_keys.iter().all(|key| !key.contains("decoy")),
        "nothing on the card may mark a decoy: {card_keys:?}"
    );
    assert!(
        card["session_id"].is_i64() && card["session_trail"] == json!([]),
        "a decoy must look like the first action of a session: {card}"
    );

    let database_url = read_test_database_url().expect("the database URL was checked above");
    let (client, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
        .await
        .expect("the test must reach Postgres");
    tokio::spawn(connection);
    let row = client
        .query_one(
            "SELECT sha256, nonce FROM actions WHERE account_id = $1 AND is_decoy",
            &[&server.account_id],
        )
        .await
        .expect("the decoy row must exist");
    let (sha256, nonce): (String, String) = (row.get("sha256"), row.get("nonce"));
    assert_eq!(
        poll_action(&server, &executor_token, &sha256, &nonce)
            .await
            .status,
        404,
        "an actor must never see a decoy"
    );

    let approved = approve_action(
        &server,
        &server.admin_token,
        card["action_id"].as_i64().expect("the card names its id"),
    )
    .await;
    assert!(
        approved.status == 200 && approved.body.get("decoy").is_none(),
        "by default a missed decoy stays silent, so operators do not learn which items were tests: {}",
        approved.body
    );
    assert_eq!(
        poll_action(&server, &executor_token, &sha256, &nonce)
            .await
            .status,
        404,
        "an approved decoy must stay invisible to the executor"
    );

    crate::decoys::plant_decoy(&server.state, server.account_id)
        .await
        .expect("a second decoy must be planted");
    let second = call_admin(
        &server,
        &server.admin_token,
        "list_queue",
        json!({ "lane": "pending" }),
    )
    .await;
    let blocked = call_admin(
        &server,
        &server.admin_token,
        "decide_action",
        json!({ "action_id": second.body["actions"][0]["action_id"], "verdict": "block" }),
    )
    .await;
    assert_eq!(
        blocked.body["decoy"]["caught"],
        json!(true),
        "by default a caught decoy is revealed: {}",
        blocked.body
    );

    let stats = call_admin(&server, &server.admin_token, "get_stats", json!({})).await;
    assert_eq!(
        (
            stats.body["decoys"]["shown"].clone(),
            stats.body["decoys"]["operators"][0]["caught"].clone(),
            stats.body["decoys"]["operators"][0]["missed"].clone()
        ),
        (json!(2), json!(1), json!(1)),
        "admins must see each operator's decoy results: {}",
        stats.body
    );
    let exported = call_admin(&server, &server.admin_token, "export_examples", json!({})).await;
    assert_eq!(
        exported.body["examples"],
        json!([]),
        "a decoy must never become an example"
    );

    let reviewer = call_admin(
        &server,
        &server.admin_token,
        "create_operator",
        json!({ "name": "rita", "role": "reviewer" }),
    )
    .await;
    let reviewer_stats = call_admin(
        &server,
        reviewer.body["token"].as_str().expect("a reviewer token"),
        "get_stats",
        json!({}),
    )
    .await;
    assert!(
        reviewer_stats.body["decoys"].is_null(),
        "a reviewer must not see decoy results"
    );
}

#[tokio::test]
async fn without_a_license_no_decoy_is_planted_and_a_waiting_one_is_still_decided_safely() {
    let Some(server) = start_test_server_with_edition("", build_unlicensed_edition).await else {
        return;
    };
    let _executor = create_executor(&server, "tactor", "exec1").await;

    let imported = call_admin(
        &server,
        &server.admin_token,
        "import_decoys",
        json!({ "decoys": [] }),
    )
    .await;
    assert_eq!(
        imported.status, 403,
        "importing decoys must be refused without a license: {}",
        imported.body
    );
    let stats = call_admin(&server, &server.admin_token, "get_stats", json!({})).await;
    assert_eq!(
        (
            &stats.body["operators"],
            &stats.body["agreement"],
            &stats.body["decoys"]
        ),
        (&json!([]), &Value::Null, &Value::Null),
        "without a license the statistics must be the core's: {}",
        stats.body
    );

    // A decoy that was planted while the license was valid can still be waiting when it runs out.
    crate::decoys::plant_decoy(&server.state, server.account_id)
        .await
        .expect("a decoy must be planted");
    let queue = call_admin(
        &server,
        &server.admin_token,
        "list_queue",
        json!({ "lane": "pending" }),
    )
    .await;
    let approved = approve_action(
        &server,
        &server.admin_token,
        queue.body["actions"][0]["action_id"]
            .as_i64()
            .expect("the card names its id"),
    )
    .await;
    assert_eq!(
        approved.status, 200,
        "a waiting decoy must still be decided like any card: {}",
        approved.body
    );
    let exported = call_admin(&server, &server.admin_token, "export_examples", json!({})).await;
    assert_eq!(
        exported.body["examples"],
        json!([]),
        "an approved decoy must never become an example, with or without a license"
    );
}
