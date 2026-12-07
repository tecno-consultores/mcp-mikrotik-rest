// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export type MockRow = Record<string, unknown>;

export interface MockRouterState {
  singletons: Record<string, MockRow>;
  tables: Record<string, MockRow[]>;
  nextIdCounter: number;
}

export function createDefaultMockState(): MockRouterState {
  return {
    nextIdCounter: 100,
    singletons: {
      'system/identity': { name: 'edge-01.isp.local' },
      'system/resource': {
        uptime: '2w3d4h5m6s',
        version: '7.24.1 (stable)',
        'architecture-name': 'arm64',
        'board-name': 'CCR2116-12G-4S+',
        'cpu-count': '16',
        'cpu-load': '18',
        'free-memory': '14000000000',
        'total-memory': '16000000000',
        'free-hdd-space': '90000000',
        'total-hdd-space': '128000000',
        platform: 'MikroTik',
      },
      'system/routerboard': {
        routerboard: 'true',
        model: 'CCR2116-12G-4S+',
        'serial-number': 'HCA08123456',
        'current-firmware': '7.24.1',
        'upgrade-firmware': '7.24.1',
      },
      'system/routerboard/settings': {
        'protected-routerboot': 'enabled',
        'auto-upgrade': 'false',
      },
      'system/clock': {
        date: '2026-12-06',
        time: '23:59:30',
        'time-zone-name': 'UTC',
      },
      'system/ntp/client': {
        enabled: 'true',
        status: 'synchronized',
        servers: 'pool.ntp.org',
      },
      'system/package/update': {
        channel: 'stable',
        'installed-version': '7.24.1',
        'latest-version': '7.24.2',
        status: 'New version is available',
      },
      'user/settings': {
        'minimum-password-length': '12',
        'minimum-categories': '3',
      },
      'ip/ssh': {
        'strong-crypto': 'true',
        'forwarding-enabled': 'no',
      },
      'ip/dns': {
        servers: '1.1.1.1,9.9.9.9',
        'allow-remote-requests': 'false',
        'cache-size': '4096KiB',
        'cache-used': '256KiB',
      },
      'ip/cloud': {
        'ddns-enabled': 'false',
        'update-time': 'false',
      },
      'ip/smb': { enabled: 'false' },
      'ip/upnp': { enabled: 'false' },
      'ip/proxy': { enabled: 'false' },
      'ip/socks': { enabled: 'false' },
      'ip/settings': {
        'rp-filter': 'strict',
        'send-redirects': 'false',
        'accept-redirects': 'false',
        'tcp-syncookies': 'true',
        'allow-fast-path': 'true',
        'ipv4-fast-path-active': 'true',
        'ipv4-fasttrack-active': 'true',
      },
      'ipv6/settings': {
        'accept-redirects': 'no',
      },
      'ip/neighbor/discovery-settings': {
        'discover-interface-list': 'MGMT',
      },
      'tool/bandwidth-server': { enabled: 'false' },
      'tool/mac-server': { 'allowed-interface-list': 'MGMT' },
      'tool/mac-server/mac-winbox': { 'allowed-interface-list': 'MGMT' },
      'tool/mac-server/ping': { enabled: 'false' },
      'tool/romon': { enabled: 'false' },
      snmp: { enabled: 'false', 'trap-version': '3' },
      'ip/firewall/connection/tracking': {
        enabled: 'yes',
        'total-entries': '1200',
        'max-entries': '262144',
      },
    },
    tables: {
      'system/health': [
        { '.id': '*1', name: 'cpu-temperature', value: '46', type: 'C' },
        { '.id': '*2', name: 'voltage', value: '24.2', type: 'V' },
      ],
      'system/resource/cpu': [
        { '.id': '*1', cpu: 'cpu0', load: '15', irq: '2', disk: '0' },
        { '.id': '*2', cpu: 'cpu1', load: '21', irq: '3', disk: '0' },
      ],
      'system/scheduler': [],
      'system/logging': [
        {
          '.id': '*1',
          topics: 'info,warning,error,critical',
          action: 'remote-siem',
          disabled: 'false',
        },
      ],
      'system/logging/action': [
        { '.id': '*1', name: 'memory', target: 'memory' },
        { '.id': '*2', name: 'remote-siem', target: 'remote', remote: '10.10.0.50' },
      ],
      user: [
        { '.id': '*1', name: 'admin', group: 'full', disabled: 'true', address: '' },
        {
          '.id': '*2',
          name: 'noc-admin',
          group: 'full',
          disabled: 'false',
          address: '10.10.0.0/24',
        },
      ],
      'ip/service': [
        { '.id': '*1', name: 'telnet', disabled: 'true', port: '23', address: '' },
        { '.id': '*2', name: 'ftp', disabled: 'true', port: '21', address: '' },
        { '.id': '*3', name: 'www', disabled: 'true', port: '80', address: '' },
        { '.id': '*4', name: 'api', disabled: 'true', port: '8728', address: '' },
        {
          '.id': '*5',
          name: 'www-ssl',
          disabled: 'false',
          port: '443',
          certificate: 'router-tls',
          'tls-version': 'only-1.2',
          address: '10.10.0.0/24',
          'available-from': '10.10.0.0/24',
        },
        {
          '.id': '*6',
          name: 'api-ssl',
          disabled: 'true',
          port: '8729',
          certificate: 'router-tls',
          address: '10.10.0.0/24',
        },
        {
          '.id': '*7',
          name: 'ssh',
          disabled: 'false',
          port: '22',
          address: '10.10.0.0/24',
          'available-from': '10.10.0.0/24',
        },
      ],
      'snmp/community': [
        { '.id': '*1', name: 'secret-snmp-str', addresses: '10.10.0.0/24', security: 'private' },
      ],
      interface: [
        {
          '.id': '*1',
          name: 'sfp-sfpplus1',
          type: 'ether',
          running: 'true',
          disabled: 'false',
          mtu: '1500',
          l2mtu: '1580',
          'link-downs': '0',
          'rx-drop': '0',
          'tx-drop': '0',
          'rx-error': '0',
          'tx-error': '0',
        },
        {
          '.id': '*2',
          name: 'ether1',
          type: 'ether',
          running: 'true',
          disabled: 'false',
          mtu: '1500',
          l2mtu: '1580',
          'link-downs': '1',
          'rx-drop': '0',
          'tx-drop': '0',
          'rx-error': '0',
          'tx-error': '0',
        },
        {
          '.id': '*3',
          name: 'ether2',
          type: 'ether',
          running: 'false',
          disabled: 'true',
          mtu: '1500',
          l2mtu: '1580',
          'link-downs': '0',
          'rx-drop': '0',
          'tx-drop': '0',
          'rx-error': '0',
          'tx-error': '0',
        },
      ],
      'interface/ethernet': [
        {
          '.id': '*1',
          name: 'sfp-sfpplus1',
          running: 'true',
          disabled: 'false',
          speed: '10Gbps',
          mtu: '1500',
          l2mtu: '1580',
          'rx-fcs-error': '0',
          'tx-drop': '0',
          'rx-drop': '0',
          'switch-l3-hw-offloading': 'true',
        },
        {
          '.id': '*2',
          name: 'ether1',
          running: 'true',
          disabled: 'false',
          speed: '1Gbps',
          mtu: '1500',
          l2mtu: '1580',
          'rx-fcs-error': '0',
          'tx-drop': '0',
          'rx-drop': '0',
        },
        {
          '.id': '*3',
          name: 'ether2',
          running: 'false',
          disabled: 'true',
          speed: '1Gbps',
          mtu: '1500',
          l2mtu: '1580',
          'rx-fcs-error': '0',
          'tx-drop': '0',
          'rx-drop': '0',
        },
      ],
      'interface/ethernet/poe': [
        {
          '.id': '*1',
          name: 'ether1',
          'poe-out': 'auto-on',
          'poe-out-status': 'powered-on',
          'poe-out-power': '12.4',
          'poe-out-voltage': '48.1',
        },
      ],
      'interface/bridge': [
        {
          '.id': '*1',
          name: 'bridge-lan',
          'vlan-filtering': 'true',
          'dhcp-snooping': 'true',
          disabled: 'false',
        },
      ],
      'interface/bridge/port': [
        { '.id': '*1', bridge: 'bridge-lan', interface: 'ether1', trusted: 'true' },
      ],
      'interface/bridge/host': [
        {
          '.id': '*1',
          'mac-address': 'AA:BB:CC:DD:EE:01',
          interface: 'ether1',
          bridge: 'bridge-lan',
        },
      ],
      'interface/wifi': [
        {
          '.id': '*1',
          name: 'wifi1',
          disabled: 'false',
          'security.authentication-types': 'wpa3-psk',
          'security.wps': 'disable',
          'security.ft': 'false',
          'security.management-protection': 'required',
          'security.passphrase': 'SuperWifiSecret!99',
        },
      ],
      'ip/address': [
        { '.id': '*1', address: '198.51.100.2/30', interface: 'sfp-sfpplus1', disabled: 'false' },
        { '.id': '*2', address: '10.10.0.1/24', interface: 'ether1', disabled: 'false' },
      ],
      'ip/route': [
        {
          '.id': '*1',
          'dst-address': '0.0.0.0/0',
          gateway: '198.51.100.1',
          'immediate-gw': '198.51.100.1%sfp-sfpplus1',
          active: 'true',
          dynamic: 'false',
          disabled: 'false',
          distance: '1',
        },
        {
          '.id': '*2',
          'dst-address': '203.0.113.0/24',
          gateway: '198.51.100.1',
          'immediate-gw': '198.51.100.1%sfp-sfpplus1',
          active: 'true',
          bgp: 'true',
          'bgp-communities': '65001:100',
          'ext-communities': 'rt:65001:200',
          'large-communities': '65001:1:100',
          disabled: 'false',
        },
      ],
      'ipv6/route': [
        {
          '.id': '*1',
          'dst-address': '2001:db8::/32',
          gateway: 'fe80::1%sfp-sfpplus1',
          active: 'false',
          disabled: 'false',
        },
      ],
      'ip/neighbor': [
        {
          '.id': '*1',
          interface: 'ether1',
          identity: 'access-sw-01',
          platform: 'MikroTik',
          board: 'CRS328-24P-4S+',
          version: '7.24.1',
          address: '10.10.0.2',
          'mac-address': '48:8F:5A:00:00:02',
        },
      ],
      'ip/firewall/filter': [
        {
          '.id': '*1',
          chain: 'input',
          action: 'accept',
          'connection-state': 'established,related',
          disabled: 'false',
          dynamic: 'false',
          comment: 'Allow established',
        },
        {
          '.id': '*2',
          chain: 'input',
          action: 'accept',
          'src-address-list': 'MGMT',
          limit: '50,5:packet',
          disabled: 'false',
          dynamic: 'false',
          comment: 'Allow MGMT rate-limited',
        },
        {
          '.id': '*3',
          chain: 'input',
          action: 'drop',
          disabled: 'false',
          dynamic: 'false',
          comment: 'Default drop input',
        },
        {
          '.id': '*4',
          chain: 'forward',
          action: 'drop',
          'connection-state': 'invalid',
          disabled: 'false',
          dynamic: 'false',
          comment: 'Drop invalid forward',
        },
      ],
      'ip/firewall/nat': [
        {
          '.id': '*1',
          chain: 'srcnat',
          action: 'masquerade',
          'out-interface': 'sfp-sfpplus1',
          disabled: 'false',
        },
      ],
      'ip/firewall/raw': [
        {
          '.id': '*1',
          chain: 'prerouting',
          action: 'drop',
          'src-address-list': 'bogons',
          disabled: 'false',
          comment: 'Drop bogons ingress',
        },
      ],
      'ip/firewall/address-list': [
        { '.id': '*1', list: 'bogons', address: '100.64.0.0/10', disabled: 'false' },
        { '.id': '*2', list: 'MGMT', address: '10.10.0.0/24', disabled: 'false' },
      ],
      'ip/firewall/connection': [
        {
          '.id': '*1',
          'src-address': '10.10.0.25:51234',
          'dst-address': '1.1.1.1:443',
          protocol: 'tcp',
          'orig-packets': '120',
          'repl-packets': '110',
        },
        {
          '.id': '*2',
          'src-address': '10.10.0.25:51235',
          'dst-address': '8.8.8.8:53',
          protocol: 'udp',
          'orig-packets': '25',
          'repl-packets': '25',
        },
      ],
      'ip/dns/cache': [
        { '.id': '*1', name: 'mikrotik.com', type: 'A', data: '159.148.147.196', ttl: '5m' },
      ],
      'routing/bgp/session': [
        {
          '.id': '*1',
          name: 'upstream-isp-1',
          'remote.address': '198.51.100.1',
          'remote.as': '65001',
          'local.as': '65100',
          established: 'true',
          uptime: '3d12h',
          'prefix-count': '920000',
        },
      ],
      'routing/bgp/connection': [
        {
          '.id': '*1',
          name: 'upstream-isp-1',
          'remote.address': '198.51.100.1',
          'remote.as': '65001',
          'tcp-md5-key': 'BgpMd5TopSecret!',
          'use-bfd': 'true',
          'input.filter': 'bgp-in-filter',
          'output.filter': 'bgp-out-filter',
          'input.limit-process-routes-ipv4': '1200000',
          disabled: 'false',
        },
      ],
      'routing/bgp/advertisements': [
        {
          '.id': '*1',
          prefix: '198.51.100.0/24',
          peer: 'upstream-isp-1',
          'bgp-communities': '65100:500',
        },
      ],
      'routing/ospf/neighbor': [
        {
          '.id': '*1',
          instance: 'ospf-core',
          'router-id': '10.255.0.2',
          address: '10.10.0.2',
          state: 'Full',
          interface: 'ether1',
        },
      ],
      'routing/ospf/instance': [
        { '.id': '*1', name: 'ospf-core', 'router-id': '10.255.0.1', disabled: 'false' },
      ],
      'routing/ospf/interface-template': [
        {
          '.id': '*1',
          interfaces: 'ether1',
          auth: 'sha256',
          'auth-key': 'OspfSecret!',
          disabled: 'false',
        },
      ],
      'routing/bfd/session': [
        { '.id': '*1', 'remote-address': '198.51.100.1', state: 'up', uptime: '3d12h' },
      ],
      'routing/filter/rule': [
        {
          '.id': '*1',
          chain: 'bgp-in-filter',
          rule: 'if (dst in 0.0.0.0/0) { accept; }',
          disabled: 'false',
        },
      ],
      'mpls/ldp/neighbor': [{ '.id': '*1', transport: '10.255.0.2', state: 'operational' }],
      'interface/vpls': [
        { '.id': '*1', name: 'vpls-cust-1', running: 'true', 'remote-peer': '10.255.0.2' },
      ],
      radius: [
        {
          '.id': '*1',
          service: 'ppp',
          address: '10.10.0.60',
          secret: 'RadiusSecret!2026',
          timeouts: '0',
          'bad-replies': '0',
        },
      ],
      'ppp/active': [
        {
          '.id': '*A1',
          name: 'cust-pppoe-01',
          service: 'pppoe',
          address: '100.64.1.10',
          uptime: '5h12m',
          'caller-id': 'AA:BB:CC:11:22:33',
        },
      ],
      'ppp/secret': [
        { '.id': '*1', name: 'cust-pppoe-01', password: 'PppoeUserPass!123', profile: 'plan-100m' },
      ],
      'ip/pool': [{ '.id': '*1', name: 'pool-pppoe', ranges: '100.64.1.2-100.64.1.254' }],
      'ip/dhcp-server/lease': [
        {
          '.id': '*1',
          address: '10.10.0.100',
          'mac-address': 'AA:BB:CC:00:00:10',
          status: 'bound',
        },
      ],
      'ip/dhcp-server/alert': [
        {
          '.id': '*1',
          interface: 'bridge-lan',
          'valid-server': '48:8F:5A:00:00:01',
          'unknown-server': '',
        },
      ],
      'ip/arp': [
        {
          '.id': '*1',
          address: '10.10.0.2',
          'mac-address': '48:8F:5A:00:00:02',
          interface: 'ether1',
        },
      ],
      'ipv6/neighbor': [
        {
          '.id': '*1',
          address: 'fe80::1',
          'mac-address': '48:8F:5A:00:00:02',
          interface: 'ether1',
        },
      ],
      'queue/simple': [
        {
          '.id': '*1',
          name: 'q-cust-1',
          target: '100.64.1.10/32',
          dropped: '0/0',
          'max-limit': '100M/100M',
        },
      ],
      'queue/tree': [
        { '.id': '*1', name: 'qt-wan', parent: 'sfp-sfpplus1', dropped: '0', rate: '12500000' },
      ],
      'interface/wireguard': [
        {
          '.id': '*1',
          name: 'wg0',
          'private-key': 'WG_PRIVATE_KEY_SECRET',
          'listen-port': '51820',
        },
      ],
      'ip/ipsec/active-peers': [
        { '.id': '*1', 'remote-address': '203.0.113.50', state: 'established', uptime: '1d2h' },
      ],
      log: [
        { '.id': '*1', time: '12:00:01', topics: 'system,info', message: 'router booted cleanly' },
        { '.id': '*2', time: '12:05:10', topics: 'bgp,warning', message: 'peer flap detected' },
        {
          '.id': '*3',
          time: '12:06:00',
          topics: 'system,error,critical',
          message: 'link down on ether1',
        },
      ],
      file: [],
    },
  };
}
