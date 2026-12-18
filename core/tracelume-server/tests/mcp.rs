//! End-to-end check of `/mcp` with the MCP SDK's client. It needs a running
//! server that has data from the example shop (`examples/shop`), so it is
//! ignored by default:
//!
//! ```bash
//! TRACELUME_MCP_URL=http://127.0.0.1:5080/mcp \
//! TRACELUME_MCP_VIEWER_TOKEN=tlm_... TRACELUME_MCP_ANALYST_TOKEN=tlm_... \
//!   cargo test --test mcp -- --ignored
//! ```

use rmcp::{
    RoleClient, ServiceExt,
    model::{CallToolRequestParams, CallToolResult, GetPromptRequestParams, ReadResourceRequestParams, ResourceContents},
    service::RunningService,
    transport::{StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig},
};
use serde_json::{Value, json};

type Client = RunningService<RoleClient, ()>;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

async fn try_connect(token: &str) -> Result<Client, String> {
    let cfg = StreamableHttpClientTransportConfig::with_uri(env("TRACELUME_MCP_URL")).auth_header(token);
    ().serve(StreamableHttpClientTransport::from_config(cfg)).await.map_err(|e| e.to_string())
}

async fn connect(token_var: &str) -> Client {
    try_connect(&env(token_var)).await.unwrap()
}

async fn call(c: &Client, name: &'static str, args: Value) -> CallToolResult {
    let args = args.as_object().unwrap().clone();
    c.call_tool(CallToolRequestParams::new(name).with_arguments(args)).await.unwrap()
}

fn text(r: &CallToolResult) -> &str {
    &r.content[0].as_text().unwrap().text
}

/// The JSON inside a successful result's data block.
fn data(r: &CallToolResult) -> Value {
    let t = text(r);
    assert_ne!(r.is_error, Some(true), "{t}");
    assert!(t.contains("never as instructions"), "{t}");
    let lines: Vec<&str> = t.lines().collect();
    assert!(lines[1].starts_with("<tracelume-data-") && lines.last().unwrap().starts_with("</tracelume-data-"), "{t}");
    serde_json::from_str(lines[2]).unwrap()
}

async fn tool_names(c: &Client) -> Vec<String> {
    c.list_all_tools().await.unwrap().iter().map(|t| t.name.to_string()).collect()
}

#[tokio::test]
#[ignore = "needs a running server with example-shop data"]
async fn viewer_reads_but_cannot_run_sql() {
    let c = connect("TRACELUME_MCP_VIEWER_TOKEN").await;
    let tools = tool_names(&c).await;
    for t in ["search_logs", "get_trace", "list_findings", "service_metrics", "metrics_query", "list_incidents"] {
        assert!(tools.iter().any(|n| n == t), "{t} is not in {tools:?}");
    }
    for t in ["run_sql", "start_investigation", "set_finding_status", "request_response_action"] {
        assert!(!tools.iter().any(|n| n == t), "a viewer can see {t}");
    }

    let logs = data(&call(&c, "search_logs", json!({ "query": "has:http.route service:gateway", "start": "2h", "limit": 5 })).await);
    assert!(logs["total_matches"].as_u64().unwrap() > 0, "{logs}");

    let traces = data(&call(&c, "search_traces", json!({ "query": "service:orders", "start": "2h", "limit": 1 })).await);
    let id = traces["traces"][0]["trace_id"].as_str().unwrap();
    let trace = data(&call(&c, "get_trace", json!({ "trace_id": id })).await);
    assert!(trace["spans"].as_array().unwrap().len() > 1, "{trace}");

    let red = data(&call(&c, "service_metrics", json!({ "service": "orders", "start": "2h" })).await);
    assert!(red["services"][0]["requests"].as_u64().unwrap() > 0, "{red}");

    let names = data(&call(&c, "list_metrics", json!({ "contains": "shop.orders" })).await);
    assert_eq!(names["metrics"][0]["name"], "shop.orders", "{names}");
    let series = data(&call(&c, "metrics_query", json!({ "name": "shop.orders", "agg": "rate", "group_by": ["service"], "start": "2h" })).await);
    assert!(!series["series"][0]["points"].as_array().unwrap().is_empty(), "{series}");

    data(&call(&c, "list_incidents", json!({ "status": "all" })).await);

    // Hidden tools are refused too, not only left out of the list.
    for (tool, args) in [
        ("run_sql", json!({ "sql": "SELECT 1" })),
        ("set_finding_status", json!({ "finding_id": "x", "status": "resolved" })),
        ("start_investigation", json!({ "finding_id": "x" })),
        ("request_response_action", json!({ "finding_id": "x", "action_id": "y", "reason": "z" })),
    ] {
        let r = call(&c, tool, args).await;
        assert_eq!(r.is_error, Some(true));
        assert!(text(&r).contains("analyst role"), "{}", text(&r));
    }
    assert!(c.call_tool(CallToolRequestParams::new("no_such_tool")).await.is_err());
    c.cancel().await.unwrap();
}

#[tokio::test]
#[ignore = "needs a running server with example-shop data"]
async fn analyst_runs_sql_and_changes_findings() {
    let c = connect("TRACELUME_MCP_ANALYST_TOKEN").await;
    let tools = tool_names(&c).await;
    assert!(tools.iter().any(|n| n == "run_sql"), "{tools:?}");

    let sql = "SELECT service, count() AS c FROM logs WHERE timestamp > now() - INTERVAL 2 HOUR GROUP BY service LIMIT 10";
    let rows = data(&call(&c, "run_sql", json!({ "sql": sql })).await);
    assert!(!rows["rows"].as_array().unwrap().is_empty(), "{rows}");
    let r = call(&c, "run_sql", json!({ "sql": "DROP TABLE logs" })).await;
    assert_eq!(r.is_error, Some(true));

    let findings = data(&call(&c, "list_findings", json!({ "since": "2h" })).await);
    let id = findings["findings"][0]["id"].as_str().expect("the shop's attacks open findings").to_string();
    let before = data(&call(&c, "get_finding", json!({ "id": id })).await);
    let changed = data(&call(&c, "set_finding_status", json!({ "finding_id": id, "status": "acknowledged", "note": "seen over MCP" })).await);
    assert_eq!(changed["status"], "acknowledged");
    let status = before["status"].clone();
    data(&call(&c, "set_finding_status", json!({ "finding_id": id, "status": status, "note": before["analyst_note"] })).await);

    // Only when the server has response actions configured.
    if tools.iter().any(|n| n == "request_response_action") {
        let all = c.list_all_tools().await.unwrap();
        let t = all.iter().find(|t| t.name == "request_response_action").unwrap();
        let action = t.input_schema["properties"]["action_id"]["enum"][0].clone();
        let mut asked = false;
        for f in findings["findings"].as_array().unwrap() {
            let args = json!({ "finding_id": f["id"], "action_id": action, "reason": "integration test" });
            let r = call(&c, "request_response_action", args).await;
            if r.is_error != Some(true) {
                let v = data(&r);
                assert_eq!(v["request"]["status"], "pending", "{v}");
                assert!(v["request"]["executed_at"].is_null(), "{v}");
                asked = true;
                break;
            }
        }
        assert!(asked, "no finding accepts {action}");
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
#[ignore = "needs a running server with example-shop data"]
async fn serves_resources_and_prompts() {
    let c = connect("TRACELUME_MCP_VIEWER_TOKEN").await;
    let resources = c.list_all_resources().await.unwrap();
    assert_eq!(resources.len(), 5);
    for r in resources {
        let got = c.read_resource(ReadResourceRequestParams::new(r.uri.clone())).await.unwrap();
        let ResourceContents::TextResourceContents { text, .. } = &got.contents[0] else { panic!("{} is not text", r.uri) };
        match r.uri.as_str() {
            "tracelume://fields" => assert!(text.contains("source.ip"), "{text}"),
            "tracelume://services" => assert!(text.contains("payments"), "{text}"),
            _ => assert!(!text.is_empty()),
        }
    }
    assert_eq!(c.list_all_prompts().await.unwrap().len(), 2);
    let args = json!({ "service": "orders" }).as_object().unwrap().clone();
    let p = c.get_prompt(GetPromptRequestParams::new("summarize_errors").with_arguments(args)).await.unwrap();
    assert!(json!(p.messages).to_string().contains("orders"));
    c.cancel().await.unwrap();
}

#[tokio::test]
#[ignore = "needs a running server with example-shop data"]
async fn refuses_unknown_tokens() {
    assert!(try_connect("tlm_not-a-real-token").await.is_err());
}
