Feature: MCP MikroTik REST Streamable HTTP Contract & Zero-Trust Security BDD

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

  Scenario: Unsupported HTTP method GET /mcp returns 405 with Allow: POST
    Given url baseUrl + '/mcp'
    And header Authorization = 'Bearer ' + bearerToken
    When method get
    Then status 405
    And match header Allow == 'POST'

  Scenario: Authenticated tools/list exposes exactly 21 read-only MCP tools
    Given url baseUrl + '/mcp'
    And headers mcpHeaders
    And request { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }
    When method post
    Then status 200
    And match response.result.tools == '#[21]'

  Scenario: Authenticated tools/call mikrotik_get_router_health returns live RouterOS v7 metadata with zero secret leakage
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

  Scenario: Authenticated mikrotik_query_readonly blocks denylisted user path fail-closed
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
