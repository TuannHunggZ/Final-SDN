from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.arp import arp
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.icmp import icmp
from pox.lib.addresses import IPAddr, EthAddr
from pox.lib.recoco import Timer

log = core.getLogger()

# ICMP Type constants
ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACH = 3
ICMP_CODE_NET_UNREACH = 0

# ==============================================
# CONFIGURATION FOR 3 ROUTERS
# ==============================================

# Router 1 (s1) - DPID: 1
router1_config = {
    'dpid': 1,
    'name': 's1',
    'routing_table': [
        {'network': '10.0.1.0/24', 'gateway': '10.0.1.1', 'next_hop': None},
        {'network': '10.0.2.0/24', 'gateway': '10.0.10.1', 'next_hop': '10.0.10.2'},
        {'network': '10.0.3.0/24', 'gateway': '10.0.10.1', 'next_hop': '10.0.10.2'},
        {'network': '10.0.10.0/24', 'gateway': '10.0.10.1', 'next_hop': None},
        {'network': '10.0.20.0/24', 'gateway': '10.0.10.1', 'next_hop': '10.0.10.2'},
    ],
    'interfaces': {
        '10.0.1.1': EthAddr('00:00:00:00:01:01'),
        '10.0.10.1': EthAddr('00:00:00:00:10:01'),
    }
}

# Router 2 (s2) - DPID: 2
router2_config = {
    'dpid': 2,
    'name': 's2',
    'routing_table': [
        {'network': '10.0.2.0/24', 'gateway': '10.0.2.1', 'next_hop': None},
        {'network': '10.0.3.0/24', 'gateway': '10.0.20.1', 'next_hop': '10.0.20.2'},
        {'network': '10.0.1.0/24', 'gateway': '10.0.10.2', 'next_hop': '10.0.10.1'},
        {'network': '10.0.10.0/24', 'gateway': '10.0.10.2', 'next_hop': None},
        {'network': '10.0.20.0/24', 'gateway': '10.0.20.1', 'next_hop': None},
    ],
    'interfaces': {
        '10.0.2.1': EthAddr('00:00:00:00:02:01'),
        '10.0.10.2': EthAddr('00:00:00:00:10:02'),
        '10.0.20.1': EthAddr('00:00:00:00:20:01'),
    }
}

# Router 3 (s3) - DPID: 3
router3_config = {
    'dpid': 3,
    'name': 's3',
    'routing_table': [
        {'network': '10.0.3.0/24', 'gateway': '10.0.3.1', 'next_hop': None},
        {'network': '10.0.2.0/24', 'gateway': '10.0.20.2', 'next_hop': '10.0.20.1'},
        {'network': '10.0.1.0/24', 'gateway': '10.0.20.2', 'next_hop': '10.0.20.1'},
        {'network': '10.0.10.0/24', 'gateway': '10.0.20.2', 'next_hop': '10.0.20.1'},
        {'network': '10.0.20.0/24', 'gateway': '10.0.20.2', 'next_hop': None},
    ],
    'interfaces': {
        '10.0.3.1': EthAddr('00:00:00:00:03:01'),
        '10.0.20.2': EthAddr('00:00:00:00:20:02'),
        '10.0.30.1': EthAddr('00:00:00:00:30:01'),
    }
}

# Router state storage
router_states = {}

# ==============================================
# MONITORING STATE CLASS
# ==============================================
class MonitoringState:
    """Store monitoring statistics for traffic analysis"""

    def __init__(self):
        # Per-host statistics
        self.host_stats = {}

        # Per-protocol statistics
        self.protocol_stats = {
            'TCP': {'bytes': 0, 'packets': 0},
            'UDP': {'bytes': 0, 'packets': 0},
            'ICMP': {'bytes': 0, 'packets': 0},
            'OTHER': {'bytes': 0, 'packets': 0},
        }

        self.processed_flows = set()

    def update_host_stats(self, src_ip, dst_ip, byte_count, packet_count):
        if src_ip not in self.host_stats:
            self.host_stats[src_ip] = {'tx_bytes': 0, 'rx_bytes': 0,
                                       'tx_packets': 0, 'rx_packets': 0}
        if dst_ip not in self.host_stats:
            self.host_stats[dst_ip] = {'tx_bytes': 0, 'rx_bytes': 0,
                                       'tx_packets': 0, 'rx_packets': 0}

        self.host_stats[src_ip]['tx_bytes'] += byte_count
        self.host_stats[dst_ip]['rx_bytes'] += byte_count
        self.host_stats[src_ip]['tx_packets'] += packet_count
        self.host_stats[dst_ip]['rx_packets'] += packet_count

    def update_protocol_stats(self, protocol, byte_count, packet_count):
        if protocol not in self.protocol_stats:
            self.protocol_stats[protocol] = {'bytes': 0, 'packets': 0}

        self.protocol_stats[protocol]['bytes'] += byte_count
        self.protocol_stats[protocol]['packets'] += packet_count

    def log_statistics(self, router_name):
        log.info("=" * 60)
        log.info("[MONITOR] Statistics for router: %s", router_name)
        log.info("=" * 60)

        log.info("[MONITOR] Per-Host Statistics:")
        for ip, stats in self.host_stats.items():
            log.info(
                "[MONITOR] Host %s: TX=%d bytes (%d pkts), RX=%d bytes (%d pkts)",
                ip, stats['tx_bytes'], stats['tx_packets'],
                stats['rx_bytes'], stats['rx_packets']
            )

        log.info("[MONITOR] Per-Protocol Statistics:")
        for proto, stat in self.protocol_stats.items():
            log.info("[MONITOR] %s: %d bytes (%d pkts)", 
                     proto, stat['bytes'], stat['packets'])

        log.info("=" * 60)


# Global monitoring state per router
monitoring_states = {}

# ==============================================
# ROUTER STATE CLASS
# ==============================================

class RouterState:
    def __init__(self, config):
        self.config = config
        self.arp_cache = {}            # ARP cache: ip -> mac
        self.ip_to_port = {}           # Learned mapping: IP -> port
        self.packet_queue = {}         # Packets waiting for ARP resolution
        self.routing_table = config['routing_table']
        self.interfaces = config['interfaces']
        self.name = config['name']
        self.connection = None
    
    def learn_ip_port(self, ip, port):
        """Learn IP -> port mapping"""
        if ip not in self.ip_to_port:
            self.ip_to_port[ip] = port
            log.debug("[%s] Learned: %s is on port %d" % (self.name, ip, port))

# ==============================================
# HELPER FUNCTIONS
# ==============================================

def ip_in_network(ip, network):
    """Check whether an IP belongs to a network"""
    try:
        ip_addr = IPAddr(ip)
        net_addr, prefix = network.split('/')
        net_addr = IPAddr(net_addr)
        prefix = int(prefix)
        
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        return (ip_addr.toUnsigned() & mask) == (net_addr.toUnsigned() & mask)
    except:
        return False

def get_router_state(event):
    """Retrieve router state based on switch DPID"""
    dpid = event.connection.dpid
    if dpid not in router_states:
        if dpid == 1:
            router_states[dpid] = RouterState(router1_config)
            log.info("Initialized Router 1 (s1)")
        elif dpid == 2:
            router_states[dpid] = RouterState(router2_config)
            log.info("Initialized Router 2 (s2)")
        elif dpid == 3:
            router_states[dpid] = RouterState(router3_config)
            log.info("Initialized Router 3 (s3)")
        else:
            log.error("Unknown router DPID: %d" % dpid)
            return None
        
        # Store connection for stats requests
        router_states[dpid].connection = event.connection

        # Initialize monitoring state for this router
        if dpid not in monitoring_states:
            monitoring_states[dpid] = MonitoringState()
            log.info("[MONITORING] Initialized monitoring for router DPID=%d")

    return router_states[dpid]

def find_route(router_state, dst_ip):
    """Find routing table entry for destination IP"""
    for route in router_state.routing_table:
        if ip_in_network(dst_ip, route['network']):
            return route
    return None

def is_local_interface(router_state, ip):
    """Check if IP belongs to a router interface"""
    return ip in router_state.interfaces

def get_gateway_for_network(router_state, network):
    """Retrieve gateway for a given network"""
    for route in router_state.routing_table:
        if route['network'] == network:
            return route['gateway']
    return None

# ==============================================
# MONITORING FUNCTIONS
# ==============================================

def request_stats(dpid):
    """Request flow statistics from a switch"""
    if dpid not in router_states:
        return
    
    router_state = router_states[dpid]
    if not router_state.connection:
        log.warning("[MONITOR] No connection available for DPID=%d", dpid)
        return
    
    log.debug("[MONITOR] Requesting flow statistics from router %s (DPID=%d)",
              router_state.name, dpid)

    # Create flow stats request
    msg = of.ofp_stats_request()
    msg.body = of.ofp_flow_stats_request()
    router_state.connection.send(msg)


def handle_flow_stats(event):
    """Handle flow statistics reply from switch"""

    dpid = event.connection.dpid
    if dpid not in router_states or dpid not in monitoring_states:
        return

    router_state = router_states[dpid]
    monitor_state = monitoring_states[dpid]

    log.debug("[MONITOR] Received flow stats from router %s (DPID=%d)",
              router_state.name, dpid)

    # Process each flow statistics entry
    for flow_stat in event.stats:
        match = flow_stat.match
        byte_count = flow_stat.byte_count
        packet_count = flow_stat.packet_count

        # Skip flows with no traffic
        if byte_count == 0:
            continue

        # Extract IP addresses if available
        nw_src = match.nw_src
        nw_dst = match.nw_dst
        nw_proto = match.nw_proto

        # Determine protocol name
        protocol = 'OTHER'
        if nw_proto == 1:
            protocol = 'ICMP'
        elif nw_proto == 6:
            protocol = 'TCP'
        elif nw_proto == 17:
            protocol = 'UDP'

        # Log flow details
        if nw_src and nw_dst:
            log.debug("[MONITOR] Flow: %s -> %s, Protocol=%s, Bytes=%d, Packets=%d",
                      nw_src, nw_dst, protocol, byte_count, packet_count)

            # Update host statistics
            monitor_state.update_host_stats(str(nw_src), str(nw_dst),
                                            byte_count, packet_count)

        # Update protocol statistics
        if nw_proto:
            monitor_state.update_protocol_stats(protocol, byte_count, packet_count)

    # Log aggregated statistics
    monitor_state.log_statistics(router_state.name)


def periodic_monitoring():
    """Periodically request statistics from all routers"""
    log.debug("[MONITOR] Running periodic monitoring cycle")

    for dpid in router_states.keys():
        request_stats(dpid)

# ==============================================
# ACL RULES
# ==============================================

RULES = [
   ("INBOUND",  "TCP", 22, "DENY"),   # Block SSH into subnet
   ("INBOUND",  "TCP", 80, "DENY"),   # Block HTTP
   ("OUTBOUND", "UDP", 53, "ALLOW"),  # Allow DNS
]

# Protocol mapping
PROTO_MAP = {"TCP": 6, "UDP": 17}

def check_acl(router_state, src_ip, dst_ip, ip_proto, tp_src=None, tp_dst=None, in_port=None):
    """
    Check packet against ACL rules
    Return: "DENY", "ALLOW", or None
    """
    for direction, proto_str, port, action in RULES:
        proto = PROTO_MAP.get(proto_str)
        if proto != ip_proto:
            continue
        
        # Check direction
        if direction == "INBOUND":
            # INBOUND: packet from host entering the router's subnet
            # Determine whether dst_ip belongs to one of the router's subnets
            in_subnet = False
            for iface_ip in router_state.interfaces:
                if ip_in_network(dst_ip, iface_ip + "/24"):  # assume /24 for all subnets
                    in_subnet = True
                    break
            if not in_subnet:
                continue
            match_port = (tp_dst == port)

        elif direction == "OUTBOUND":
            # OUTBOUND: packet from router's subnet going out
            out_subnet = False
            for iface_ip in router_state.interfaces:
                if ip_in_network(src_ip, iface_ip + "/24"):
                    out_subnet = True
                    break
            if not out_subnet:
                continue
            match_port = (tp_src == port)

        else:
            continue
        
        # Port match triggers action
        if match_port:
            return action

    return None



# ==============================================
# ARP HANDLING
# ==============================================

def handle_arp_request(arp_packet, packet_in, event, router_state):
    """Handle ARP Request with Proxy ARP behavior"""
    log.info("========== ARP REQUEST ==========")
    target_ip = str(arp_packet.protodst)
    source_ip = str(arp_packet.protosrc)
    source_mac = arp_packet.hwsrc
    
    log.info("[%s] ARP Request: Who has %s? (from %s)" % (router_state.name, target_ip, source_ip))
    
    # Learn source IP -> port
    router_state.learn_ip_port(source_ip, packet_in.in_port)
    router_state.arp_cache[source_ip] = source_mac
    
    # Find route for target IP
    route = find_route(router_state, target_ip)
    
    if not route:
        log.debug("[%s] No route to %s, ignoring ARP request" % (router_state.name, target_ip))
        return
    
    reply_mac = None
    
    if is_local_interface(router_state, target_ip):
        reply_mac = router_state.interfaces[target_ip]
        log.info("[%s] ARP Reply: Target %s is router interface" % (router_state.name, target_ip))

    elif route['next_hop'] is None:
        gateway = route['gateway']
        if is_local_interface(router_state, gateway):
            reply_mac = router_state.interfaces[gateway]
            log.info("[%s] Proxy ARP: Replying for %s using gateway %s MAC" % 
                    (router_state.name, target_ip, gateway))

    else:
        src_route = find_route(router_state, source_ip)
        if src_route and src_route['next_hop'] is None:
            local_gateway = src_route['gateway']
            if is_local_interface(router_state, local_gateway):
                reply_mac = router_state.interfaces[local_gateway]
                log.info("[%s] Proxy ARP remote: Replying for %s using gateway %s MAC" % 
                        (router_state.name, target_ip, local_gateway))
    
    if not reply_mac:
        log.debug("[%s] Cannot determine reply MAC for %s" % (router_state.name, target_ip))
        return
    
    arp_reply = arp()
    arp_reply.hwsrc = reply_mac
    arp_reply.hwdst = source_mac
    arp_reply.opcode = arp.REPLY
    arp_reply.protosrc = IPAddr(target_ip)
    arp_reply.protodst = IPAddr(source_ip)
    
    ether = ethernet()
    ether.type = ethernet.ARP_TYPE
    ether.src = reply_mac
    ether.dst = source_mac
    ether.payload = arp_reply
    
    msg = of.ofp_packet_out()
    msg.data = ether.pack()
    msg.actions.append(of.ofp_action_output(port=packet_in.in_port))
    event.connection.send(msg)
    
    log.info("[%s] Sent ARP Reply: %s is at %s" % (router_state.name, target_ip, reply_mac))

def handle_arp_reply(arp_packet, packet_in, event, router_state):
    """Handle ARP Reply and update ARP cache"""
    log.info("========== ARP REPLY ==========")
    source_ip = str(arp_packet.protosrc)
    source_mac = arp_packet.hwsrc
    
    router_state.arp_cache[source_ip] = source_mac
    router_state.learn_ip_port(source_ip, packet_in.in_port)
    
    log.info("[%s] ARP Cache updated: %s -> %s" % (router_state.name, source_ip, source_mac))
    
    if source_ip in router_state.packet_queue:
        log.info("[%s] Processing %d queued packets for %s" % 
                (router_state.name, len(router_state.packet_queue[source_ip]), source_ip))
        for queued in router_state.packet_queue[source_ip]:
            # queued contains packet_in, event, dst_ip, next_hop, src_ip, ip_proto, eth_src, in_port
            forward_ip_packet(
                queued['packet_in'],
                queued['event'],
                queued['dst_ip'],
                queued['next_hop'],
                router_state,
                queued.get('ip_packet'),   # may be None for some edge cases
                queued.get('packet')       # original ethernet frame
            )
        del router_state.packet_queue[source_ip]

def send_arp_request(target_ip, event, router_state):
    """Send ARP Request for a specific IP"""
    log.info("========== ARP SEND REQUEST ==========")
    route = find_route(router_state, target_ip)
    if not route:
        return
    
    if route['next_hop'] is None:
        gateway = route['gateway']
    else:
        next_hop_route = find_route(router_state, route['next_hop'])
        if not next_hop_route:
            return
        gateway = next_hop_route['gateway']
    
    if not is_local_interface(router_state, gateway):
        return
    
    arp_req = arp()
    arp_req.hwsrc = router_state.interfaces[gateway]
    arp_req.hwdst = EthAddr("ff:ff:ff:ff:ff:ff")
    arp_req.opcode = arp.REQUEST
    arp_req.protosrc = IPAddr(gateway)
    arp_req.protodst = IPAddr(target_ip)
    
    ether = ethernet()
    ether.type = ethernet.ARP_TYPE
    ether.src = router_state.interfaces[gateway]
    ether.dst = EthAddr("ff:ff:ff:ff:ff:ff")
    ether.payload = arp_req
    
    msg = of.ofp_packet_out()
    msg.data = ether.pack()
    msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
    event.connection.send(msg)
    
    log.info("[%s] Sent ARP Request for %s" % (router_state.name, target_ip))

# ==============================================
# IP PACKET HANDLING
# ==============================================

def handle_ip_packet(ip_packet, packet, packet_in, event, router_state):
    """Handle IPv4 packets"""
    log.info("========== IP PACKET ==========")
    src_ip = str(ip_packet.srcip)
    dst_ip = str(ip_packet.dstip)
    
    log.debug("[%s] IP packet: %s -> %s" % (router_state.name, src_ip, dst_ip))
    
    router_state.learn_ip_port(src_ip, packet_in.in_port)
    
    if is_local_interface(router_state, dst_ip):
        if ip_packet.protocol == ipv4.ICMP_PROTOCOL:
            icmp_packet = ip_packet.payload
            if icmp_packet.type == ICMP_ECHO_REQUEST:
                log.info("[%s] ICMP Echo Request to router %s" % (router_state.name, dst_ip))
                send_icmp_reply(ip_packet, packet, packet_in, event, router_state)
                return
        log.debug("[%s] Packet destined to router interface, ignoring" % router_state.name)
        return
    
    # Get source/destination ports if TCP/UDP
    tp_src = None
    tp_dst = None
    if ip_packet.protocol == ipv4.TCP_PROTOCOL or ip_packet.protocol == ipv4.UDP_PROTOCOL:
        tp_src = ip_packet.payload.srcport
        tp_dst = ip_packet.payload.dstport

    acl_action = check_acl(
        router_state,
        str(ip_packet.srcip),
        str(ip_packet.dstip),
        ip_packet.protocol,
        tp_src,
        tp_dst,
        packet_in.in_port
    )

    if acl_action == "DENY":
        log.info("[%s] ACL DENY: Dropping packet %s:%s -> %s:%s" %
                (router_state.name, ip_packet.srcip, tp_src, ip_packet.dstip, tp_dst))

        # Drop packet and install a high-priority DROP flow
        msg = of.ofp_flow_mod()
        msg.match.dl_type = ethernet.IP_TYPE
        msg.match.nw_dst = ip_packet.dstip
        msg.match.tp_dst = tp_dst
        if ip_packet.protocol:
            msg.match.nw_proto = ip_packet.protocol
        msg.priority = 50000   # high priority
        msg.idle_timeout = 30
        msg.hard_timeout = 60
        # No action -> drop
        event.connection.send(msg)
        return

    elif acl_action == "ALLOW":
        log.info("[%s] ACL ALLOW: Forwarding packet %s:%s -> %s:%s" %
                (router_state.name, ip_packet.srcip, tp_src, ip_packet.dstip, tp_dst))

        # Lower priority forwarding
        route_packet(ip_packet, packet, packet_in, event, dst_ip, router_state)

    else:
        # No ACL match -> forward normally
        route_packet(ip_packet, packet, packet_in, event, dst_ip, router_state)

def route_packet(ip_packet, packet, packet_in, event, dst_ip, router_state):
    """Route packet toward its destination IP"""
    log.info("========== ROUTING ==========")
    src_ip = str(ip_packet.srcip)
    ip_proto = ip_packet.protocol
    
    route = find_route(router_state, dst_ip)
    
    if not route:
        log.info("[%s] Network unreachable for %s" % (router_state.name, dst_ip))
        send_icmp_unreachable(ip_packet, packet, packet_in, event, router_state)
        return
    
    if route['next_hop'] is None:
        next_hop = dst_ip
        log.debug("[%s] Local subnet routing to %s" % (router_state.name, dst_ip))
    else:
        next_hop = route['next_hop']
        log.debug("[%s] Remote routing: dst=%s via next_hop=%s" % 
                  (router_state.name, dst_ip, next_hop))
    
    if next_hop in router_state.arp_cache and next_hop in router_state.ip_to_port:
        # we have MAC and port -> forward now (pass ip_packet and packet so forward can install reverse flow)
        forward_ip_packet(packet_in, event, dst_ip, next_hop, router_state, ip_packet, packet)
    else:
        log.info("[%s] Missing MAC/port for %s, queuing and sending ARP" %
                (router_state.name, next_hop))
        if next_hop not in router_state.packet_queue:
            router_state.packet_queue[next_hop] = []
            send_arp_request(next_hop, event, router_state)
        # store extra info for reverse flow installation later
        router_state.packet_queue[next_hop].append({
            'packet_in': packet_in,
            'event': event,
            'dst_ip': dst_ip,
            'next_hop': next_hop,
            'ip_packet': ip_packet,
            'packet': packet
        })

def forward_ip_packet(packet_in, event, dst_ip, next_hop, router_state, ip_packet=None, packet=None):
    """Forward IP packet with MAC rewriting and install flows (forward + reverse)"""
    log.info("========== FORWARD PACKET ==========")
    if next_hop not in router_state.arp_cache:
        log.error("[%s] Cannot forward: missing MAC for %s" % (router_state.name, next_hop))
        return
    
    if next_hop not in router_state.ip_to_port:
        log.error("[%s] Cannot forward: missing port for %s" % (router_state.name, next_hop))
        return
    
    dst_mac = router_state.arp_cache[next_hop]
    out_port = router_state.ip_to_port[next_hop]
    
    next_hop_route = find_route(router_state, next_hop)
    if not next_hop_route:
        log.error("[%s] Cannot determine route for next_hop %s" % (router_state.name, next_hop))
        return
    
    gateway = next_hop_route['gateway']
    src_mac = router_state.interfaces.get(gateway)
    
    if not src_mac:
        log.error("[%s] Cannot determine source MAC for gateway %s" % (router_state.name, gateway))
        return
    
    # Send packet out with MAC rewrite
    msg = of.ofp_packet_out()
    msg.data = packet_in.data
    msg.actions.append(of.ofp_action_dl_addr.set_src(src_mac))
    msg.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
    msg.actions.append(of.ofp_action_output(port=out_port))
    
    event.connection.send(msg)
    log.info("[%s] Forwarded to dst=%s via next_hop=%s (MAC:%s, port:%d)" %
             (router_state.name, dst_ip, next_hop, dst_mac, out_port))
    
    # Extract info for flows
    ip_proto = None
    src_ip_str = None
    dst_port = None
    eth_src = None
    in_port = None
    if ip_packet is not None:
        ip_proto = ip_packet.protocol
        src_ip_str = str(ip_packet.srcip)
        if ip_proto in [6, 17] and hasattr(ip_packet, 'payload'):
            dst_port = ip_packet.payload.dstport
    if packet is not None:
        eth_src = packet.src
    if src_ip_str and src_ip_str in router_state.ip_to_port:
        in_port = router_state.ip_to_port[src_ip_str]
    
    # Install forward flow (match dl_type, nw_dst, nw_src, optionally nw_proto)
    if src_ip_str:
        install_flow(event, src_ip=src_ip_str, dst_ip=dst_ip, dst_mac=dst_mac, src_mac=src_mac,
                     out_port=out_port, router_state=router_state, ip_proto=ip_proto, dst_port=dst_port)
    else:
        install_flow(event, src_ip=None, dst_ip=dst_ip, dst_mac=dst_mac, src_mac=src_mac,
                     out_port=out_port, router_state=router_state, ip_proto=ip_proto, dst_port=dst_port)
    
    # Install reverse flow: packets destined to src_ip should be sent back
    if src_ip_str and eth_src and in_port:
        src_route = find_route(router_state, src_ip_str)
        if src_route:
            src_gateway = src_route['gateway']
            router_src_mac = router_state.interfaces.get(src_gateway)
            if router_src_mac:
                install_flow(
                    event,
                    src_ip=dst_ip,          # match source IP = original destination
                    dst_ip=src_ip_str,      # match destination = original source
                    dst_mac=eth_src,        # set destination MAC = original host MAC
                    src_mac=router_src_mac, # set source MAC = router MAC
                    out_port=in_port,
                    router_state=router_state,
                    ip_proto=ip_proto,
                    dst_port=dst_port,
                    reverse=True
                )
            else:
                log.debug("[%s] Cannot determine router MAC for reverse flow towards %s" %
                          (router_state.name, src_ip_str))
        else:
            log.debug("[%s] No route to source %s when installing reverse flow" %
                      (router_state.name, src_ip_str))
    else:
        log.debug("[%s] Not enough info to install reverse flow (src_ip=%s, eth_src=%s, in_port=%s)" %
                  (router_state.name, src_ip_str, eth_src, in_port))

# ==============================================
# ICMP HANDLING
# ==============================================

def send_icmp_reply(ip_packet, packet, packet_in, event, router_state):
    """Send ICMP Echo Reply (Ping reply)"""
    log.info("========== ICMP REPLY ==========")
    icmp_request = ip_packet.payload
    
    icmp_reply = icmp()
    icmp_reply.type = ICMP_ECHO_REPLY
    icmp_reply.code = 0
    icmp_reply.payload = icmp_request.payload
    
    ip_reply = ipv4()
    ip_reply.protocol = ipv4.ICMP_PROTOCOL
    ip_reply.srcip = ip_packet.dstip
    ip_reply.dstip = ip_packet.srcip
    ip_reply.payload = icmp_reply
    
    ether = ethernet()
    ether.type = ethernet.IP_TYPE
    ether.src = packet.dst
    ether.dst = packet.src
    ether.payload = ip_reply
    
    msg = of.ofp_packet_out()
    msg.data = ether.pack()
    msg.actions.append(of.ofp_action_output(port=packet_in.in_port))
    event.connection.send(msg)
    
    log.info("[%s] Sent ICMP Echo Reply to %s" % (router_state.name, ip_packet.srcip))

def send_icmp_unreachable(ip_packet, packet, packet_in, event, router_state):
    """Send ICMP Network Unreachable"""
    log.info("========== Sending ICMP Destination Unreachable ==========")
    icmp_unreach = icmp()
    icmp_unreach.type = ICMP_DEST_UNREACH
    icmp_unreach.code = ICMP_CODE_NET_UNREACH
    
    orig_ip = ip_packet.pack()[:28]
    icmp_unreach.payload = orig_ip
    
    src_route = find_route(router_state, str(ip_packet.srcip))
    src_gateway = src_route['gateway'] if src_route else None
    
    ip_reply = ipv4()
    ip_reply.protocol = ipv4.ICMP_PROTOCOL
    ip_reply.srcip = IPAddr(src_gateway) if src_gateway else ip_packet.dstip
    ip_reply.dstip = ip_packet.srcip
    ip_reply.payload = icmp_unreach
    
    router_mac = router_state.interfaces.get(src_gateway, packet.dst)
    
    ether = ethernet()
    ether.type = ethernet.IP_TYPE
    ether.src = router_mac
    ether.dst = packet.src
    ether.payload = ip_reply
    
    msg = of.ofp_packet_out()
    msg.data = ether.pack()
    msg.actions.append(of.ofp_action_output(port=packet_in.in_port))
    event.connection.send(msg)
    
    log.info("[%s] Sent ICMP Network Unreachable to %s" % 
             (router_state.name, ip_packet.srcip))

# ==============================================
# FLOW MOD
# ==============================================

def install_flow(event, src_ip, dst_ip, dst_mac, src_mac, out_port, router_state, ip_proto=None, dst_port=None, reverse=False):
    """Install a flow entry for the destination IP (optionally match protocol). reverse flag for logging only."""
    if reverse:
        log.info("[FLOW-REVERSE] Installing reverse flow: dst=%s on router=%s", dst_ip, router_state.name)
    else:
        log.info("[FLOW] Installing forward flow: dst=%s on router=%s", dst_ip, router_state.name)

    msg = of.ofp_flow_mod()
    msg.match.dl_type = ethernet.IP_TYPE
    msg.match.nw_dst = IPAddr(dst_ip)
    msg.match.nw_src = IPAddr(src_ip)

    if ip_proto is not None:
        try:
            msg.match.nw_proto = int(ip_proto)
            log.info("[FLOW] Matching protocol nw_proto=%s", ip_proto)
        except Exception:
            log.debug("[FLOW] Could not set nw_proto match (value: %s)" % str(ip_proto))

        if dst_port is not None and ip_proto in [6, 17]:
            msg.match.tp_dst = int(dst_port)
            log.info("[FLOW] Matching destination port tp_dst=%s", dst_port)

    msg.idle_timeout = 30
    msg.hard_timeout = 60

    # actions: rewrite src/dst MAC and output to port
    msg.actions.append(of.ofp_action_dl_addr.set_src(src_mac))
    msg.actions.append(of.ofp_action_dl_addr.set_dst(dst_mac))
    msg.actions.append(of.ofp_action_output(port=out_port))

    event.connection.send(msg)

    if reverse:
        log.info("[FLOW-REVERSE] Reverse flow installed: dst=%s -> port %d", dst_ip, out_port)
    else:
        log.info("[FLOW] Forward flow installed: dst=%s -> port %d", dst_ip, out_port)

# ==============================================
# MAIN HANDLER
# ==============================================

def _handle_PacketIn(event):
    """Main handler for PacketIn events"""
    packet = event.parsed
    packet_in = event.ofp
    
    if not packet.parsed:
        log.warning("Ignoring incomplete packet")
        return
    
    router_state = get_router_state(event)
    if not router_state:
        return

    if packet.type == ethernet.ARP_TYPE:
        arp_packet = packet.payload
        if arp_packet.opcode == arp.REQUEST:
            handle_arp_request(arp_packet, packet_in, event, router_state)
        elif arp_packet.opcode == arp.REPLY:
            handle_arp_reply(arp_packet, packet_in, event, router_state)
    
    elif packet.type == ethernet.IP_TYPE:
        ip_packet = packet.payload
        handle_ip_packet(ip_packet, packet, packet_in, event, router_state)

def launch():
    """Start the controller"""
    core.openflow.miss_send_len = 0xffff
    
    core.openflow.addListenerByName("PacketIn", _handle_PacketIn)
    core.openflow.addListenerByName("FlowStatsReceived", handle_flow_stats)

    # Start periodic monitoring
    Timer(5, periodic_monitoring, recurring=True)
    log.info("[MONITOR] Periodic monitoring started (every 5s)")

    log.info("Simple Router Controller started")
    log.info("Router 1 (s1) routing table:")
    for route in router1_config['routing_table']:
        log.info("  %s via %s (next_hop: %s)" % 
                (route['network'], route['gateway'], route['next_hop']))
    log.info("Router 2 (s2) routing table:")
    for route in router2_config['routing_table']:
        log.info("  %s via %s (next_hop: %s)" % 
                (route['network'], route['gateway'], route['next_hop']))
    log.info("Router 3 (s3) routing table:")
    for route in router3_config['routing_table']:
        log.info("  %s via %s (next_hop: %s)" % 
                (route['network'], route['gateway'], route['next_hop']))
