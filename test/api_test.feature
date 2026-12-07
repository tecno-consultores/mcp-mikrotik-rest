Feature: MCP MikroTik REST v1.3.0 Streamable HTTP Contract & Zero-Trust Security BDD

  Background:
    * def baseUrl = karate.properties['baseUrl'] || 'http://qa-bdd-sut:8080'
    * def bearerToken = karate.properties['bearerToken'] || 'fake-bdd-bearer-token-1234567890'
    * def mcpHeaders = { Authorization: '#("Bearer " + bearerToken)', 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' }

  Scenario: Unauthenticated POST /mcp returns 401 with WWW-Authenticate and OWASP security headers
    Given url baseUrl + '/mcp'
    And header Content-Type = 'application/json'
    And request { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }
    When method post
    Then status 401
    And match header WWW-Authenticate == 'Bearer'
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

  Scenario: Authenticated tools/list exposes all 29 v1.3.0 MCP tools with outputSchema and annotations
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }
    When method post
    Then status 200
    And match response.result.tools == '#[29]'
    And match each response.result.tools contains { outputSchema: '#notnull', annotations: '#notnull' }
    * def toolNames = $response.result.tools[*].name
    And match toolNames contains 'mikrotik_inspect_menu_schema'
    And match toolNames contains 'mikrotik_inspect_modern_v7'
    And match toolNames contains 'mikrotik_export_compliance_sarif'
    And match toolNames contains 'mikrotik_plan_cis_remediation'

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

  Scenario: Authenticated resources/list exposes 5 mikrotik:// resources and renders anti-XSS UI widgets
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 11, method: 'resources/list', params: {} }
    When method post
    Then status 200
    And match response.result.resources == '#[5]'
    * def resourceUris = $response.result.resources[*].uri
    And match resourceUris contains 'mikrotik://ui/topology-l2'
    And match resourceUris contains 'mikrotik://ui/cis-scorecard'

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 12,
        "method": "resources/read",
        "params": { "uri": "mikrotik://ui/topology-l2" }
      }
      """
    When method post
    Then status 200
    And match response.result.contents[0].mimeType == 'text/html'
    And match response.result.contents[0].text contains 'Content-Security-Policy'
    And match response.result.contents[0].text contains 'bdd-edge'
    * assert !response.result.contents[0].text.contains('fake-bdd-routeros-password-9876')

    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request
      """
      {
        "jsonrpc": "2.0",
        "id": 13,
        "method": "resources/read",
        "params": { "uri": "mikrotik://ui/cis-scorecard" }
      }
      """
    When method post
    Then status 200
    And match response.result.contents[0].mimeType == 'text/html'
    And match response.result.contents[0].text contains 'Content-Security-Policy'
    And match response.result.contents[0].text contains 'bdd-edge'
    * assert !response.result.contents[0].text.contains('fake-bdd-routeros-password-9876')
