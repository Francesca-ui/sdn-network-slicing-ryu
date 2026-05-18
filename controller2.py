from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

# Definizione Host 
HOST_1 = '00:00:00:00:00:01'
HOST_2 = '00:00:00:00:00:02'
HOST_3 = '00:00:00:00:00:03'
HOST_4 = '00:00:00:00:00:04'

# Protocolli
PROTO_IP = 0x0800
PROTO_ARP = 0x0806
PROTO_UDP = 17

# Configurazione Servizio
PRIORITY_VIDEO_PORT = 8888  

# Livelli di Priorità 
PRIO_HIGH = 2000  # Traffico Video
PRIO_LOW  = 1000  # Traffico Best Effort
PRIO_ARP  = 500   # ARP


class CustomQoSController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        
        # Configurazione Switch Edge (S1, S4)
        self.edge_config = {
            1: {HOST_1: 1, HOST_2: 2, 'fast_lane': 3, 'slow_lane': 4},       
            4: {HOST_3: 1, HOST_4: 2, 'from_fast': 3, 'from_slow': 4},  
        }
        
        # Configurazione Switch Core (S2, S3)
        self.core_config = {
            2: {'uplink_s1': 1, 'downlink_s4': 2},  # S2 (High Bandwidth)
            3: {'uplink_s1': 1, 'downlink_s4': 2},  # S3 (Low Bandwidth)
        }

    def add_flow(self, dp, prio, match, actions):
        p, ofp = dp.ofproto_parser, dp.ofproto
        inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        # Installiamo la regola
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=prio, match=match, instructions=inst))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        p, ofp = dp.ofproto_parser, dp.ofproto
        dpid = dp.id

        self.logger.info("--> Configurazione Switch %s avviata...", dpid)

        # 1. Regola Base: Invia al controller i pacchetti sconosciuti (Table-miss)
        self.add_flow(dp, 0, p.OFPMatch(),
                      [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        
        # 2. Regola Base: ARP Flood (per permettere la scoperta dei MAC)
        self.add_flow(dp, PRIO_ARP, p.OFPMatch(eth_type=PROTO_ARP),
                      [p.OFPActionOutput(ofp.OFPP_FLOOD)])

        # --- LOGICA SWITCH 1 (Ingresso) ---
        if dpid == 1:
            fast = self.edge_config[1]['fast_lane']
            slow = self.edge_config[1]['slow_lane']

            # Instradamento H1/H2 -> H3/H4 (Video vs Standard)
            self._install_service_paths(dp, HOST_1, HOST_3, fast, slow)
            self._install_service_paths(dp, HOST_2, HOST_3, fast, slow)
            self._install_service_paths(dp, HOST_1, HOST_4, fast, slow)
            self._install_service_paths(dp, HOST_2, HOST_4, fast, slow)

            # Comunicazione locale (ritorno H1 <-> H2)
            # H1 -> H2
            self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=HOST_1, eth_dst=HOST_2),
                          [p.OFPActionOutput(self.edge_config[1][HOST_2])])
            # H2 -> H1
            self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=HOST_2, eth_dst=HOST_1),
                          [p.OFPActionOutput(self.edge_config[1][HOST_1])])

            # Ricezione traffico di ritorno da H3/H4
            for h_remote in [HOST_3, HOST_4]:
                for h_local in [HOST_1, HOST_2]:
                    self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=h_remote, eth_dst=h_local),
                                  [p.OFPActionOutput(self.edge_config[1][h_local])])
            
            self.logger.info("    [S1] Regole di Service Slicing applicate.")

        # --- LOGICA SWITCH 4 (Uscita) ---
        elif dpid == 4:
            from_fast = self.edge_config[4]['from_fast']
            from_slow = self.edge_config[4]['from_slow']

            # Consegna traffico in arrivo da S2/S3 verso gli host locali
            for h_src in [HOST_1, HOST_2]:
                for h_dst in [HOST_3, HOST_4]:
                    self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=h_src, eth_dst=h_dst),
                                  [p.OFPActionOutput(self.edge_config[4][h_dst])])

            # Instradamento traffico di RITORNO (H3/H4 -> H1/H2)
            # Anche il ritorno rispetta la priorità video
            self._install_service_paths(dp, HOST_3, HOST_1, from_fast, from_slow)
            self._install_service_paths(dp, HOST_4, HOST_1, from_fast, from_slow)
            self._install_service_paths(dp, HOST_3, HOST_2, from_fast, from_slow)
            self._install_service_paths(dp, HOST_4, HOST_2, from_fast, from_slow)

            # Comunicazione locale H3 <-> H4
            self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=HOST_3, eth_dst=HOST_4),
                          [p.OFPActionOutput(self.edge_config[4][HOST_4])])
            self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_src=HOST_4, eth_dst=HOST_3),
                          [p.OFPActionOutput(self.edge_config[4][HOST_3])])

            self.logger.info("    [S4] Regole di Service Slicing applicate.")

        # --- LOGICA SWITCH 2 (Core FAST/UPPER) ---
        elif dpid == 2:
            out_port = self.core_config[2]['downlink_s4']
            return_port = self.core_config[2]['uplink_s1']

            for src in (HOST_1, HOST_2):
                for dst in (HOST_3, HOST_4):
                    # Traffico Video (Alta Priorità)
                    self.add_flow(dp, PRIO_HIGH,
                                  p.OFPMatch(eth_type=PROTO_IP, eth_src=src, eth_dst=dst,
                                             ip_proto=PROTO_UDP, udp_dst=PRIORITY_VIDEO_PORT),
                                  [p.OFPActionOutput(out_port)])
                    # Traffico Normale (Bassa Priorità)
                    self.add_flow(dp, PRIO_LOW,
                                  p.OFPMatch(eth_src=src, eth_dst=dst),
                                  [p.OFPActionOutput(out_port)])
            
            # Ritorno generico verso S1
            for dst in (HOST_1, HOST_2):
                self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_dst=dst),
                              [p.OFPActionOutput(return_port)])

        # --- LOGICA SWITCH 3  ---
        elif dpid == 3:
            out_port = self.core_config[3]['downlink_s4']
            return_port = self.core_config[3]['uplink_s1']

            for src in (HOST_1, HOST_2):
                for dst in (HOST_3, HOST_4):
                    # Anche su S3 definiamo le regole, nel caso traffico video finisca qui per errore
                    self.add_flow(dp, PRIO_HIGH,
                                  p.OFPMatch(eth_type=PROTO_IP, eth_src=src, eth_dst=dst,
                                             ip_proto=PROTO_UDP, udp_dst=PRIORITY_VIDEO_PORT),
                                  [p.OFPActionOutput(out_port)])
                    # Traffico Normale
                    self.add_flow(dp, PRIO_LOW,
                                  p.OFPMatch(eth_src=src, eth_dst=dst),
                                  [p.OFPActionOutput(out_port)])
            
            # Ritorno generico verso S1
            for dst in (HOST_1, HOST_2):
                self.add_flow(dp, PRIO_LOW, p.OFPMatch(eth_dst=dst),
                              [p.OFPActionOutput(return_port)])

    # Helper function per installare la doppia regola (Video vs Standard)
    def _install_service_paths(self, dp, src, dst, out_fast, out_slow):
        p = dp.ofproto_parser
        
        # 1. Regola VIDEO (UDP Port 8888) -> Fast Lane
        match_video = p.OFPMatch(eth_type=PROTO_IP, eth_src=src, eth_dst=dst,
                                 ip_proto=PROTO_UDP, udp_dst=PRIORITY_VIDEO_PORT)
        self.add_flow(dp, PRIO_HIGH, match_video, [p.OFPActionOutput(out_fast)])
        
        # 2. Regola DEFAULT (Tutto il resto) -> Slow Lane
        match_default = p.OFPMatch(eth_src=src, eth_dst=dst)
        self.add_flow(dp, PRIO_LOW, match_default, [p.OFPActionOutput(out_slow)])