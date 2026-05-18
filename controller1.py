from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet
from ryu.lib.packet import ether_types

# Definizione Host
H_1 = '00:00:00:00:00:01' 
H_2 = '00:00:00:00:00:02' 
H_3 = '00:00:00:00:00:03' 
H_4 = '00:00:00:00:00:04' 

# Protocolli Ethernet
PROTO_ARP  = 0x0806
PROTO_IPV4 = 0x0800
PROTO_IPV6 = 0x86DD

# Definizione Slice
UPPER = {H_1, H_3}
LOWER  = {H_2, H_4}

class CustomSliceController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.port_map = {
            1: {'h_1':1, 'h_2':2, 'uplink_s2':3, 'uplink_s3':4},
            2: {'downlink_s1':1, 'uplink_s4':2},
            3: {'downlink_s1':1, 'uplink_s4':2},
            4: {'h_3':1, 'h_4':2, 'downlink_s2':3, 'downlink_s3':4}
        }
        self.mac_table = {} 

    def add_flow(self, dp, priority, match, actions=None, idle=0, hard=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = []
        if actions is not None:
            inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match, instructions=inst,
            idle_timeout=idle, hard_timeout=hard
        )
        dp.send_msg(mod)

    def get_slice_type(self, mac):
        if mac in UPPER: return 'high_band'
        if mac in LOWER:  return 'low_band'
        return 'unknown'

    def is_communication_allowed(self, src, dst):
        # Verifica se sorgente e destinazione sono nello stesso slice
        src_slice = self.get_slice_type(src)
        dst_slice = self.get_slice_type(dst)
        
        # Permetti solo se entrambi appartengono allo stesso gruppo valido
        if src_slice == 'high_band' and dst_slice == 'high_band':
            return True
        if src_slice == 'low_band' and dst_slice == 'low_band':
            return True
            
        return False

    def get_slice_ports(self, dpid, slice_type):
        """Restituisce le porte valide per uno slice su un determinato switch."""
        pm = self.port_map[dpid]
        
        # Logica Switch 1 (Ingresso Sinistra)
        if dpid == 1:
            if slice_type == 'high_band':
                return [pm['h_1'], pm['uplink_s2']]
            else:
                return [pm['h_2'], pm['uplink_s3']]
                
        # Logica Switch 2 (Core Alto)
        if dpid == 2:
            return [pm['downlink_s1'], pm['uplink_s4']] # Solo traffico high_band passa di qui
            
        # Logica Switch 3 (Core Basso)
        if dpid == 3:
            return [pm['downlink_s1'], pm['uplink_s4']] # Solo traffico low_band passa di qui
            
        # Logica Switch 4 (Ingresso Destra)
        if dpid == 4:
            if slice_type == 'high_band':
                return [pm['h_3'], pm['downlink_s2']]
            else:
                return [pm['h_4'], pm['downlink_s3']]
        return []

    def get_next_hop(self, dpid, slice_type, src, dst):
        """Calcola la porta di uscita per il prossimo salto."""
        pm = self.port_map[dpid]
        
        if dpid == 1:
            return pm['uplink_s2'] if slice_type == 'high_band' else pm['uplink_s3']
        if dpid == 2:
            return pm['uplink_s4']
        if dpid == 3:
            return pm['uplink_s4']
        if dpid == 4:
            return pm['h_3'] if slice_type == 'high_band' else pm['h_4']
        return None

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto

        # Regola Default: Invia al controller 
        self.add_flow(dp, 0, parser.OFPMatch(), 
                      [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])

        # Regola Drop IPv6 
        self.add_flow(dp, 10, parser.OFPMatch(eth_type=PROTO_IPV6), [])
        
        self.mac_table.setdefault(dp.id, {})
        self.logger.info("--> Switch %s connesso e inizializzato.", dp.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        parser, ofp = dp.ofproto_parser, dp.ofproto
        dpid = dp.id
        in_port = msg.match['in_port']
        
        pkt = packet.Packet(msg.data)
        eth_header = pkt.get_protocols(ethernet.ethernet)[0]
        
        if eth_header.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src, dst, ethtype = eth_header.src, eth_header.dst, eth_header.ethertype
        # Apprendimento MAC
        self.mac_table.setdefault(dpid, {})
        self.mac_table[dpid][src] = in_port

        if ethtype == PROTO_IPV6:
            return
        
        # Verifica Permessi Slice (Isolamento)
        if dst != 'ff:ff:ff:ff:ff:ff' and not self.is_communication_allowed(src, dst):
            self.logger.warning("ACCESSO NEGATO: Switch %s, %s -> %s (Slice mismatch)", dpid, src, dst)
            return

        # Identifica lo slice corrente
        current_slice = self.get_slice_type(src)
        if current_slice == 'unknown':
             current_slice = self.get_slice_type(dst)

        # --- Gestione ARP / Broadcast: Flood limitato allo slice ---
        if ethtype == PROTO_ARP or dst == 'ff:ff:ff:ff:ff:ff':
            valid_ports = self.get_slice_ports(dpid, current_slice)
            actions = [parser.OFPActionOutput(p) for p in valid_ports if p != in_port]
            
            # Invio pacchetto
            out = parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, 
                                      in_port=in_port, actions=actions, data=msg.data)
            dp.send_msg(out)
            # Log opzionale per debug ARP 
            self.logger.debug("ARP Flood su Switch %s per slice %s", dpid, current_slice)
            return

        # --- Gestione Unicast (Traffico IP) ---
        out_port = None
        
        # 1. Cerca nella tabella MAC se conosciamo già la destinazione
        if dst in self.mac_table[dpid]:
            candidate_port = self.mac_table[dpid][dst]
            # Verifica che la porta candidata appartenga allo slice corretto
            if candidate_port in self.get_slice_ports(dpid, current_slice):
                out_port = candidate_port

        # 2. Se non trovata o non valida, calcola next hop statico
        if out_port is None:
            out_port = self.get_next_hop(dpid, current_slice, src, dst)
            
        if out_port is None:
            self.logger.error("ERRORE ROUTING: Nessun percorso da Switch %s per %s -> %s", dpid, src, dst)
            return
            
        # Installazione Regola di Flusso
        actions = [parser.OFPActionOutput(out_port)]
        match = parser.OFPMatch(eth_src=src, eth_dst=dst, eth_type=PROTO_IPV4)
        
        # Priorità a 200, idle_timeout impostato a 60s
        self.add_flow(dp, 200, match, actions, idle=60)
        
        self.logger.info("INSTALLATA REGOLA: Switch %s, %s -> %s via Port %s (Slice: %s)", 
                         dpid, src, dst, out_port, current_slice)

        # Inoltro del pacchetto corrente
        out = parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, 
                                  in_port=in_port, actions=actions, data=msg.data)
        dp.send_msg(out)