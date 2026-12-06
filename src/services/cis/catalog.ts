// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { CisDirectiveMeta } from './types.js';

export const CIS_BASE_CATALOG: readonly CisDirectiveMeta[] = Object.freeze([
  {
    id: 'CIS-1.01',
    category: 'base',
    title: 'Default admin user disabled or renamed',
    remediation: 'Disable or remove the default admin user after creating a named admin account.',
  },
  {
    id: 'CIS-1.02',
    category: 'base',
    title: 'Administrative users restricted by source CIDR',
    remediation: 'Set allowed source CIDR in /user address for every active user.',
  },
  {
    id: 'CIS-1.03',
    category: 'base',
    title: 'Strong password policy enabled',
    remediation: 'Configure /user/settings minimum-password-length>=12 and minimum-categories>=3.',
  },
  {
    id: 'CIS-1.04',
    category: 'base',
    title: 'Cleartext management services disabled',
    remediation: 'Disable telnet, ftp, www, and api in /ip/service.',
  },
  {
    id: 'CIS-1.05',
    category: 'base',
    title: 'TLS management services use valid certificates',
    remediation: 'Assign a valid certificate and TLS>=1.2 to enabled www-ssl and api-ssl services.',
  },
  {
    id: 'CIS-1.06',
    category: 'base',
    title: 'Active management services restricted by source IP',
    remediation:
      'Set address (and available-from on RouterOS >=7.24) on all enabled /ip/service entries.',
  },
  {
    id: 'CIS-1.07',
    category: 'base',
    title: 'SSH hardened with strong-crypto and no forwarding',
    remediation: 'Set strong-crypto=yes and forwarding-enabled=no in /ip/ssh.',
  },
  {
    id: 'CIS-1.08',
    category: 'base',
    title: 'MAC-Server triple probe restricted or disabled',
    remediation: 'Restrict mac-server/mac-winbox to MGMT list or none and disable mac-ping.',
  },
  {
    id: 'CIS-1.09',
    category: 'base',
    title: 'Neighbor discovery restricted from WAN',
    remediation:
      'Restrict /ip/neighbor/discovery-settings discover-interface-list to MGMT or none.',
  },
  {
    id: 'CIS-1.10',
    category: 'base',
    title: 'Bandwidth test server disabled',
    remediation: 'Disable /tool/bandwidth-server (enabled=no) in production.',
  },
  {
    id: 'CIS-1.11',
    category: 'base',
    title: 'DNS remote requests disabled',
    remediation: 'Set allow-remote-requests=no in /ip/dns unless strictly firewalled.',
  },
  {
    id: 'CIS-1.12',
    category: 'base',
    title: 'IP Cloud DDNS disabled',
    remediation: 'Set ddns-enabled=no in /ip/cloud unless explicitly required.',
  },
  {
    id: 'CIS-1.13',
    category: 'base',
    title: 'Protected RouterBOOT enabled',
    remediation:
      'Enable protected-routerboot in /system/routerboard/settings on physical hardware.',
  },
  {
    id: 'CIS-1.14',
    category: 'base',
    title: 'NTP client enabled and synchronized',
    remediation: 'Enable /system/ntp/client and verify synchronized status.',
  },
  {
    id: 'CIS-1.15',
    category: 'base',
    title: 'Remote syslog forwarding configured',
    remediation: 'Configure a remote target in /system/logging/action.',
  },
  {
    id: 'CIS-1.16',
    category: 'base',
    title: 'Input firewall chain has explicit default drop',
    remediation: 'Add a non-dynamic catch-all drop rule at the end of chain=input.',
  },
]);

export const CIS_ISP_CATALOG: readonly CisDirectiveMeta[] = Object.freeze([
  {
    id: 'CIS-2.01',
    category: 'isp',
    title: 'Reverse Path Filtering (rp-filter) enabled',
    remediation: 'Set rp-filter=strict or loose in /ip/settings.',
  },
  {
    id: 'CIS-2.02',
    category: 'isp',
    title: 'ICMP redirects disabled',
    remediation: 'Set send-redirects=no and accept-redirects=no in /ip/settings.',
  },
  {
    id: 'CIS-2.03',
    category: 'isp',
    title: 'TCP SYN cookies enabled',
    remediation: 'Set tcp-syncookies=yes in /ip/settings.',
  },
  {
    id: 'CIS-2.04',
    category: 'isp',
    title: 'Bogon/martian ingress filtering configured',
    remediation: 'Drop bogon address-lists in /ip/firewall/raw or filter prerouting/input.',
  },
  {
    id: 'CIS-2.05',
    category: 'isp',
    title: 'BGP sessions hardened (BFD/max-prefix/MD5)',
    remediation: 'Enable BFD, prefix limits, and TCP-MD5/GTSM on active BGP peers.',
  },
  {
    id: 'CIS-2.06',
    category: 'isp',
    title: 'BGP routing filters attached to peers',
    remediation: 'Attach explicit input.filter and output.filter rules to all active BGP peers.',
  },
  {
    id: 'CIS-2.07',
    category: 'isp',
    title: 'OSPF interface authentication enabled',
    remediation: 'Configure SHA/MD5 authentication in /routing/ospf/interface-template.',
  },
  {
    id: 'CIS-2.08',
    category: 'isp',
    title: 'SNMP disabled or hardened to SNMPv3 authPriv',
    remediation:
      'Disable SNMP or enforce SNMPv3 private security with restricted src-address and non-default community.',
  },
  {
    id: 'CIS-2.09',
    category: 'isp',
    title: 'Control-plane input rate-limiting configured',
    remediation: 'Protect router control-plane with input chain rate-limit or management VRF.',
  },
  {
    id: 'CIS-2.10',
    category: 'isp',
    title: 'Proxy, SOCKS, UPnP, and RoMON disabled on ISP edge',
    remediation: 'Disable /ip/proxy, /ip/socks, /ip/upnp, and /tool/romon.',
  },
]);

export const CIS_CORP_CATALOG: readonly CisDirectiveMeta[] = Object.freeze([
  {
    id: 'CIS-3.01',
    category: 'corp',
    title: 'SMB file sharing disabled',
    remediation: 'Set enabled=no in /ip/smb.',
  },
  {
    id: 'CIS-3.02',
    category: 'corp',
    title: 'UPnP disabled',
    remediation: 'Set enabled=no in /ip/upnp.',
  },
  {
    id: 'CIS-3.03',
    category: 'corp',
    title: 'Web Proxy and SOCKS disabled',
    remediation: 'Set enabled=no in /ip/proxy and /ip/socks.',
  },
  {
    id: 'CIS-3.04',
    category: 'corp',
    title: 'Wi-Fi WPA3/WPA2-AES enforced and WPS disabled',
    remediation: 'Enforce wpa3-psk/wpa2-psk AES and set security.wps=disable on /interface/wifi.',
  },
  {
    id: 'CIS-3.05',
    category: 'corp',
    title: 'Wi-Fi management protection enabled and FT/PMKID hardened',
    remediation:
      'Enable management-protection and disable unauthenticated fast-transition caching.',
  },
  {
    id: 'CIS-3.06',
    category: 'corp',
    title: 'PoE ports avoid unsafe forced-on mode',
    remediation: 'Set poe-out=auto-on or off instead of forced-on on /interface/ethernet/poe.',
  },
  {
    id: 'CIS-3.07',
    category: 'corp',
    title: 'Bridge VLAN filtering enabled on L2 bridges',
    remediation: 'Enable vlan-filtering=yes on active /interface/bridge entries.',
  },
  {
    id: 'CIS-3.08',
    category: 'corp',
    title: 'DHCP snooping enabled on access bridges',
    remediation: 'Enable dhcp-snooping=yes on active /interface/bridge entries.',
  },
  {
    id: 'CIS-3.09',
    category: 'corp',
    title: 'Unused Ethernet ports administratively disabled',
    remediation: 'Disable physical Ethernet ports that are not running.',
  },
  {
    id: 'CIS-3.10',
    category: 'corp',
    title: 'Forward firewall drops invalid packets',
    remediation: 'Add a non-dynamic forward chain rule dropping connection-state=invalid.',
  },
]);

export const FULL_CIS_CATALOG: readonly CisDirectiveMeta[] = Object.freeze([
  ...CIS_BASE_CATALOG,
  ...CIS_ISP_CATALOG,
  ...CIS_CORP_CATALOG,
]);
