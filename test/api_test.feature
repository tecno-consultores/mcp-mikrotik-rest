Feature: MCP MikroTik REST v3.0.0 Streamable HTTP Contract, Safe Mode & Zero-Trust RBAC BDD

  Background:
    * def baseUrl = karate.properties['baseUrl'] || 'http://qa-bdd-sut:8080'
    * def bearerToken = karate.properties['bearerToken'] || 'fake-bdd-fixture-bearer-token-0123456789abcdef'
    * def nocToken = karate.properties['nocToken'] || 'fake-bdd-noc-token-0123456789abcdef'
    * def mcpHeaders = { Authorization: '#("Bearer " + bearerToken)', 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' }
    * def nocHeaders = { Authorization: '#("Bearer " + nocToken)', 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' }

  Scenario: GET and HEAD /healthz return 200 ok with OWASP security headers and reject POST with 405
    Given url baseUrl + '/healthz'
    When method get
    Then status 200
    And match response.status == 'ok'
    And match header X-Content-Type-Options == 'nosniff'

    Given url baseUrl + '/healthz'
    When method head
    Then status 200
    And match header X-Content-Type-Options == 'nosniff'

    Given url baseUrl + '/healthz'
    When method post
    Then status 405
    And match header Allow == 'GET, HEAD'

  Scenario: Pre-auth CIDR allowlist returns 403, invalid Content-Type returns 415, and RPM burst returns 429 with Retry-After
    Given url baseUrl + '/mcp'
    And header X-Forwarded-For = '203.0.113.99'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 901, method: 'tools/list', params: {} }
    When method post
    Then status 403
    And match header X-Content-Type-Options == 'nosniff'

    Given url baseUrl + '/mcp'
    And header Authorization = 'Bearer ' + bearerToken
    And header Content-Type = 'text/plain'
    And header Accept = 'application/json, text/event-stream'
    And request 'plain-text-not-json'
    When method post
    Then status 415

    * def makeBatch =
      """
      function(offset) {
        var arr = [];
        for (var i = 0; i < 18; i++) {
          arr.push({ jsonrpc: '2.0', id: offset + i, method: 'tools/list', params: {} });
        }
        return arr;
      }
      """
    Given url baseUrl + '/mcp'
    And header X-Forwarded-For = '10.250.250.9'
    And headers mcpHeaders
    And request makeBatch(1000)
    When method post
    Then status 200

    Given url baseUrl + '/mcp'
    And header X-Forwarded-For = '10.250.250.9'
    And headers mcpHeaders
    And request makeBatch(1100)
    When method post
    Then status 200

    Given url baseUrl + '/mcp'
    And header X-Forwarded-For = '10.250.250.9'
    And headers mcpHeaders
    And request makeBatch(1200)
    When method post
    Then status 200

    Given url baseUrl + '/mcp'
    And header X-Forwarded-For = '10.250.250.9'
    And headers mcpHeaders
    And request makeBatch(1300)
    When method post
    Then status 429
    And match header Retry-After == '#notnull'

  Scenario: Unauthenticated POST /mcp returns 401 with Bearer challenge and OWASP security headers
    Given url baseUrl + '/mcp'
    And header Content-Type = 'application/json'
    And request { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }
    When method post
    Then status 401
    And match header WWW-Authenticate contains 'Bearer'
    And match header X-Content-Type-Options == 'nosniff'
    And match header Referrer-Policy == 'no-referrer'
    And match header X-Frame-Options == 'DENY'

  Scenario: Unsupported HTTP method GET /mcp returns 405 with Allow: POST
    Given url baseUrl + '/mcp'
    And header Authorization = 'Bearer ' + bearerToken
    When method get
    Then status 405
    And match header Allow == 'POST'

  Scenario: GET /.well-known/oauth-protected-resource returns RFC 9728 metadata
    Given url baseUrl + '/.well-known/oauth-protected-resource'
    When method get
    Then status 200
    And match response.resource contains '/mcp'
    And match response.bearer_methods_supported contains 'header'
    And match response.scopes_supported contains ['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate']

  Scenario: Authenticated admin tools/list exposes all 30 v3.1+ MCP tools (26 RO + 4 Mut) with outputSchema and annotations
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }
    When method post
    Then status 200
    And match response.result.tools == '#[30]'
    And match each response.result.tools contains { outputSchema: '#notnull', annotations: '#notnull' }
    * def toolNames = $response.result.tools[*].name
    And match toolNames contains 'mikrotik_inspect_menu_schema'
    And match toolNames contains 'mikrotik_inspect_modern_v7'
    And match toolNames contains 'mikrotik_export_compliance_sarif'
    And match toolNames contains 'mikrotik_plan_cis_remediation'
    And match toolNames contains 'mikrotik_plan_poe_aware_upgrade'
    And match toolNames contains 'mikrotik_plan_maintenance_waves'

  Scenario: Authenticated tools/call mikrotik_get_router_health returns live RouterOS v7 metadata and TLS cert summary with zero secret leakage
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_get_router_health",
          "arguments": { "router_id": "bdd-edge" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.router_id == 'bdd-edge'
    And match response.result.structuredContent.routeros_version contains '7.24'
    And match response.result.structuredContent.certificates_summary.available == true
    And match response.result.structuredContent.certificates_summary.total == 1
    * string rawBody = response
    * assert !rawBody.contains('fake-bdd-routeros-password-9876')

  Scenario: Authenticated tools/call mikrotik_run_cis_audit evaluates all 36 CIS directives with zero fail_closed
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_run_cis_audit",
          "arguments": { "router_id": "bdd-edge", "profile": "all" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.summary.total == 36
    And match response.result.structuredContent.summary.fail_closed == 0

  Scenario: Authenticated mikrotik_query_readonly blocks denylisted user and console paths fail-closed
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "user" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.isError == true
    And match response.result.content[0].text contains 'DENYLISTED_PATH'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "console/inspect" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.isError == true
    And match response.result.content[0].text contains 'DENYLISTED_PATH'

  Scenario: Authenticated mikrotik_inspect_menu_schema inspects ip/service with graceful static fallback on HTTP 403
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_inspect_menu_schema",
          "arguments": { "router_id": "bdd-edge", "menu_path": "ip/service", "routeros_version": "7.24.1" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.router_id == 'bdd-edge'
    And match response.result.structuredContent.menu_path == 'ip/service'
    And match response.result.structuredContent.source == 'static_compatibility_dictionary'
    And match response.result.structuredContent.attributes contains 'available-from'

  Scenario: Authenticated mikrotik_inspect_modern_v7 inspects certificates and degrades gracefully on missing container package
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_inspect_modern_v7",
          "arguments": { "router_id": "bdd-edge", "domain": "certificates" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.status == 'OK'
    And match response.result.structuredContent.domain == 'certificates'
    And match response.result.structuredContent.summary.total_certificates == 1

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_inspect_modern_v7",
          "arguments": { "router_id": "bdd-edge", "domain": "containers" }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.status == 'UNSUPPORTED_ON_HARDWARE'
    And match response.result.structuredContent.domain == 'containers'

  Scenario: Authenticated mikrotik_export_compliance_sarif emits valid SARIF 2.1.0 offline with zero secret leakage
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_export_compliance_sarif",
          "arguments": { "router_id": "bdd-edge", "format": "sarif", "offline_cve_only": true }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.format == 'sarif'
    And match response.result.structuredContent.document.version == '2.1.0'
    And match response.result.structuredContent.routers_evaluated == 1
    * string rawBody = response
    * assert !rawBody.contains('fake-bdd-routeros-password-9876')

  Scenario: Authenticated admin resources/list exposes 6 mikrotik:// resources including 9 blueprints and SHA-256 CSP widgets
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 11, method: 'resources/list', params: {} }
    When method post
    Then status 200
    And match response.result.resources == '#[6]'
    * def resourceUris = $response.result.resources[*].uri
    And match resourceUris contains 'mikrotik://ui/topology-l2'
    And match resourceUris contains 'mikrotik://ui/cis-scorecard'
    And match resourceUris contains 'mikrotik://mutation/blueprints'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 12, method: 'resources/read', params: { uri: 'mikrotik://mutation/blueprints' } }
    When method post
    Then status 200
    And match response.result.contents[0].mimeType == 'application/json'
    And match response.result.contents[0].text contains 'remote_syslog_siem'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 13, method: 'resources/read', params: { uri: 'mikrotik://ui/topology-l2' } }
    When method post
    Then status 200
    And match response.result.contents[0].mimeType == 'text/html'
    And match response.result.contents[0].text contains "script-src 'sha256-"
    And match response.result.contents[0].text contains 'bdd-edge'
    * assert !response.result.contents[0].text.contains('frame-ancestors')

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 14, method: 'resources/read', params: { uri: 'mikrotik://ui/cis-scorecard' } }
    When method post
    Then status 200
    And match response.result.contents[0].mimeType == 'text/html'
    And match response.result.contents[0].text contains "script-src 'sha256-"
    And match response.result.contents[0].text contains 'bdd-edge'
    * assert !response.result.contents[0].text.contains('frame-ancestors')

  Scenario: Authenticated admin prompts/list exposes 10 SOP prompts and Safe Mode plan + dry_run + apply round-trips cleanly
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 15, method: 'prompts/list', params: {} }
    When method post
    Then status 200
    And match response.result.prompts == '#[10]'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 16,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_plan_network_change",
          "arguments": {
            "router_id": "bdd-edge",
            "ros_path": "ip/firewall/address-list",
            "http_method": "PUT",
            "payload": { "list": "bdd-smoke", "address": "192.0.2.77", "comment": "karate-bdd" },
            "justification": "Karate BDD Safe Mode round-trip"
          }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.status == 'PLANNED'
    And match response.result.structuredContent.plan_mode == 'single_step'
    And match response.result.structuredContent.steps_count == 1
    And match response.result.structuredContent.router_mutated == false
    * def propId = response.result.structuredContent.proposal_id
    * def confCode = response.result.structuredContent.confirmation_code

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 17,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_apply_planned_change",
          "arguments": { "proposal_id": "#(propId)", "confirmation_code": "#(confCode)", "dry_run": true }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.status == 'DRY_RUN_PREVIEW'
    And match response.result.structuredContent.proposal_consumed == false

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 18,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_apply_planned_change",
          "arguments": { "proposal_id": "#(propId)", "confirmation_code": "#(confCode)", "safemode_seconds": 30 }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.status == 'APPLIED_AND_VERIFIED'
    And match response.result.structuredContent.router_mutated == true
    And match response.result.structuredContent.plan_mode == 'single_step'
    And match response.result.structuredContent.steps_count == 1

  Scenario: Scoped NOC viewer token (mikrotik:read, noc-l1) is blocked fail-closed from mutations, CIS scorecard, blueprints, and SOP-4
    Given url baseUrl + '/mcp'
    And headers nocHeaders
    And request { jsonrpc: '2.0', id: 19, method: 'resources/list', params: {} }
    When method post
    Then status 200
    * def nocResUris = $response.result.resources[*].uri
    And match nocResUris !contains 'mikrotik://ui/cis-scorecard'
    And match nocResUris !contains 'mikrotik://mutation/blueprints'

    Given url baseUrl + '/mcp'
    And headers nocHeaders
    And request { jsonrpc: '2.0', id: 20, method: 'resources/read', params: { uri: 'mikrotik://mutation/blueprints' } }
    When method post
    Then status 200
    And match response.error.code == -32600
    And match response.error.message contains 'not permitted'
    And match response.error.message contains 'bdd-noc-ro'
    And match response.error.message contains 'noc-l1'

    Given url baseUrl + '/mcp'
    And headers nocHeaders
    And request { jsonrpc: '2.0', id: 21, method: 'prompts/get', params: { name: 'sop_safe_change_plan_and_safemode', arguments: { router_id: 'bdd-edge', change_goal: 'blocked' } } }
    When method post
    Then status 200
    And match response.error.code == -32600
    And match response.error.message contains 'not permitted'
    And match response.error.message contains 'bdd-noc-ro'
    And match response.error.message contains 'noc-l1'

    Given url baseUrl + '/mcp'
    And headers nocHeaders
    And request { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'mikrotik_plan_network_change', arguments: { router_id: 'bdd-edge', ros_path: 'ip/dns/set', http_method: 'POST', payload: { servers: '1.1.1.1' }, justification: 'should fail' } } }
    When method post
    Then status 200
    And match response.error.code == -32600
    And match response.error.message contains 'not permitted'
    And match response.error.message contains 'bdd-noc-ro'
    And match response.error.message contains 'noc-l1'

  @REQ-325 @REQ-326
  Scenario: Authenticated mikrotik_query_readonly paginates with next_offset/pagination_hint, aggregates with group_by, and rejects invalid group_by (-32602)
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 23,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "ip/firewall/address-list", "limit": 1, "offset": 0 }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.has_more == true
    And match response.result.structuredContent.truncated == true
    And match response.result.structuredContent.returned_count == 1
    And match response.result.structuredContent.next_offset == 1
    And match response.result.structuredContent.pagination_hint == '#string'
    And match response.result.structuredContent.pagination_hint contains 'offset=1'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "ip/firewall/address-list", "limit": 1, "offset": 1 }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.offset == 1
    And match response.result.structuredContent.returned_count == 1

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 25,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "ip/firewall/address-list", "group_by": "list", "limit": 1 }
        }
      }
      """
    When method post
    Then status 200
    And match response.result.structuredContent.group_by == 'list'
    And match response.result.structuredContent.total_groups == '#? _ >= 2'
    And match response.result.structuredContent.returned_count == 1
    And match response.result.structuredContent.total_returned == 1
    And match response.result.structuredContent.has_more == true
    And match response.result.structuredContent.truncated == true
    And match response.result.structuredContent.next_offset == 1
    And match response.result.structuredContent.pagination_hint == '#string'
    And match response.result.structuredContent.items == []
    And match response.result.structuredContent.groups == '#[1]'
    And match response.result.structuredContent.groups[0].value == '#string'
    And match response.result.structuredContent.groups[0].count == '#number'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 26,
        "method": "tools/call",
        "params": {
          "name": "mikrotik_query_readonly",
          "arguments": { "router_id": "bdd-edge", "ros_path": "ip/firewall/address-list", "group_by": "../bad" }
        }
      }
      """
    When method post
    Then status 200
    And match response.error.code == -32602
