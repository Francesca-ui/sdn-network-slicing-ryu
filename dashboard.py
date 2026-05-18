from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.app.wsgi import WSGIApplication, ControllerBase, route
from webob import Response
import time, json

APP_INSTANCE_NAME = "custom_slicing_dashboard"

class CustomDashboardApp(app_manager.RyuApp):
    OFP_VERSIONS = [0x04] 
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.wsgi: WSGIApplication = kwargs["wsgi"]
        self.datapaths = {}
        self.flows_stats = {}
        self.last_poll_at = 0.0
        self.prev_totals = None

        # Definizione IP e MAC Host
        self.H1, self.H2, self.H3, self.H4 = "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"
        self.H1_MAC, self.H2_MAC = "00:00:00:00:00:01", "00:00:00:00:00:02"
        self.H3_MAC, self.H4_MAC = "00:00:00:00:00:03", "00:00:00:00:00:04"

        # Configurazioni Monitoraggio
        self.VIDEO_UDP_PORT = 9999 
        self.POLL_INTERVAL = 2.5

        # Registrazione Controller Web
        self.wsgi.register(DashboardController, {APP_INSTANCE_NAME: self})
        self.monitor_thread = hub.spawn(self._stats_loop)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    def _stats_loop(self):
        while True:
            # Richiedi statistiche a tutti gli switch connessi
            for dp in list(self.datapaths.values()):
                req = dp.ofproto_parser.OFPFlowStatsRequest(dp)
                dp.send_msg(req)
            
            self.last_poll_at = time.time()
            hub.sleep(self.POLL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply(self, ev):
        dpid = ev.msg.datapath.id
        rows = []
        for s in ev.msg.body:
            rows.append({
                "priority": s.priority,
                "packet_count": s.packet_count,
                "byte_count": s.byte_count,
                "match": s.match.to_jsondict(),
            })
        self.flows_stats[dpid] = rows

    # --- Logica di Classificazione Traffico ---

    def _is_video_traffic(self, match_json):
        """Identifica traffico video sulla porta specifica."""
        try:
            fields = match_json["OFPMatch"]["oxm_fields"]
        except Exception:
            return False
        
        ip_proto, udp_dst = None, None
        for f in fields:
            tlv = f.get("OXMTlv", f)
            fld, val = tlv.get("field"), tlv.get("value")
            if fld == "ip_proto": ip_proto = val
            if fld in ("udp_dst", "udp_dst_port"): udp_dst = val
            
        return (ip_proto == 17) and (udp_dst == self.VIDEO_UDP_PORT)

    def _extract_ips(self, match_json):
        src = dst = None
        try:
            fields = match_json["OFPMatch"]["oxm_fields"]
        except Exception:
            return src, dst
        for f in fields:
            tlv = f.get("OXMTlv", f)
            fld, val = tlv.get("field"), tlv.get("value")
            if fld in ("ipv4_src", "ip_src"): src = val
            if fld in ("ipv4_dst", "ip_dst"): dst = val
        return src, dst

    def _extract_macs(self, match_json):
        src = dst = None
        try:
            fields = match_json["OFPMatch"]["oxm_fields"]
        except Exception:
            return src, dst
        for f in fields:
            tlv = f.get("OXMTlv", f)
            fld, val = tlv.get("field"), tlv.get("value")
            if fld == "eth_src": src = val
            if fld == "eth_dst": dst = val
        return src, dst

    def get_aggregated_data(self):
        agg = {
            "last_poll_at": self.last_poll_at,
            "switch_count": len(self.datapaths),
            "totals": {"video_bytes": 0, "video_packets": 0,
                       "be_bytes": 0, "be_packets": 0},
            "slices": {"upper": {"bytes": 0}, "lower": {"bytes": 0}},
            "by_switch": {}
        }

        for dpid, flows in self.flows_stats.items():
            sw_stats = {"video_bytes": 0, "video_packets": 0,
                        "be_bytes": 0, "be_packets": 0}
            
            for f in flows:
                m = f.get("match", {})
                pk, by = f.get("packet_count", 0), f.get("byte_count", 0)

                # Classificazione Servizio (Video vs Best Effort)
                if self._is_video_traffic(m):
                    sw_stats["video_bytes"] += by
                    sw_stats["video_packets"] += pk
                else:
                    sw_stats["be_bytes"] += by
                    sw_stats["be_packets"] += pk

                # Classificazione Topologica (Upper vs Lower Slice)
                src_ip, dst_ip = self._extract_ips(m)
                
                # Check per IP
                if {src_ip, dst_ip} == {self.H1, self.H3}:
                    agg["slices"]["upper"]["bytes"] += by
                elif {src_ip, dst_ip} == {self.H2, self.H4}:
                    agg["slices"]["lower"]["bytes"] += by
                else:
                    # Fallback check per MAC
                    src_mac, dst_mac = self._extract_macs(m)
                    if {src_mac, dst_mac} == {self.H1_MAC, self.H3_MAC}:
                        agg["slices"]["upper"]["bytes"] += by
                    elif {src_mac, dst_mac} == {self.H2_MAC, self.H4_MAC}:
                        agg["slices"]["lower"]["bytes"] += by

            agg["by_switch"][str(dpid)] = sw_stats
            
            # Aggiorna totali globali
            agg["totals"]["video_bytes"] += sw_stats["video_bytes"]
            agg["totals"]["video_packets"] += sw_stats["video_packets"]
            agg["totals"]["be_bytes"] += sw_stats["be_bytes"]
            agg["totals"]["be_packets"] += sw_stats["be_packets"]

        # Calcolo Throughput Istantaneo (Mb/s)
        now = time.time()
        if self.prev_totals:
            dt = max(now - self.prev_totals["ts"], 0.5) # Evita divisione per zero
            
            video_diff = agg["totals"]["video_bytes"] - self.prev_totals["v"]
            be_diff = agg["totals"]["be_bytes"] - self.prev_totals["b"]
            
            # Correzione per reset contatori (se controller riavviato)
            if video_diff < 0: video_diff = 0
            if be_diff < 0: be_diff = 0

            agg["throughput"] = {
                "video_mbps": (video_diff * 8) / (1e6 * dt),
                "be_mbps": (be_diff * 8) / (1e6 * dt),
            }
        else:
            agg["throughput"] = {"video_mbps": 0, "be_mbps": 0}

        self.prev_totals = {
            "v": agg["totals"]["video_bytes"],
            "b": agg["totals"]["be_bytes"],
            "ts": now
        }
        return agg


# Controller Web per Dashboard
class DashboardController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.app: CustomDashboardApp = data[APP_INSTANCE_NAME]

    @route('ui', '/ui', methods=['GET'])
    def ui(self, req, **kwargs):
        if req.GET.get('data') == '1':
            return Response(json_body=self.app.get_aggregated_data())

        # Pagina HTML Dashboard - MODIFICATO CON COLORI VERDE (UPPER) e ROSSO (LOWER)
        html = """<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>SDN Slice Monitor</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 20px; background-color: #f3f4f6; color: #1f2937; }
        h1 { margin: 0 0 10px 0; color: #111827; }
        .sub { color: #6b7280; font-size: 0.9em; margin-bottom: 30px; }
        
        .grid-container {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 20px;
        }

        .card {
            background: white;
            border-radius: 12px;
            padding: 20px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            border: 1px solid #e5e7eb;
        }

        .card h3 { margin-top: 0; font-size: 1.1em; color: #374151; border-bottom: 2px solid #f3f4f6; padding-bottom: 10px; margin-bottom: 15px; }

        .status-box {
            display: flex;
            justify-content: space-between;
            margin-bottom: 20px;
        }
        .metric { text-align: center; }
        .metric-val { font-size: 1.5em; font-weight: bold; color: #2563eb; }
        .metric-label { font-size: 0.8em; color: #6b7280; }
    </style>
</head>
<body>

    <h1>SDN Network Slicing Monitor</h1>
    <div class="sub">Dashboard di Controllo Real-Time • Aggiornamento: 1s</div>

    <div class="card status-box">
        <div class="metric">
            <div class="metric-val" id="swCount">—</div>
            <div class="metric-label">Switch Attivi</div>
        </div>
        <div class="metric">
            <div class="metric-val" id="lastPoll">—</div>
            <div class="metric-label">Ultimo Check</div>
        </div>
        <div class="metric">
             <div class="metric-val" style="color: #10b981;">ONLINE</div>
             <div class="metric-label">Status</div>
        </div>
    </div>

    <div class="grid-container">
        <div class="card">
            <h3>Throughput in Tempo Reale (Mb/s)</h3>
            <canvas id="throughputChart" height="200"></canvas>
        </div>
        
        <div class="card">
            <h3>Traffico Cumulativo per Slice (Bytes)</h3>
            <canvas id="sliceChart" height="200"></canvas>
        </div>
        
        <div class="card" style="grid-column: 1 / -1;">
            <h3>Analisi Switch: Video (Upper) vs Standard (Lower)</h3>
            <canvas id="perSwitchChart" height="100"></canvas>
        </div>
    </div>

<script>
// Configurazione Grafici
const tCtx = document.getElementById('throughputChart').getContext('2d');
const sCtx = document.getElementById('sliceChart').getContext('2d');
const pCtx = document.getElementById('perSwitchChart').getContext('2d');

// --- MODIFICA COLORI: UPPER=VERDE (#00cc00), LOWER=ROSSO (#ff0000) ---

// Grafico 1: Throughput
let throughputChart = new Chart(tCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [
            // Upper Slice (Video) -> VERDE
            { 
                label: 'Video (Upper/Priority)', 
                data: [], 
                borderColor: '#00cc00', 
                backgroundColor: 'rgba(0, 204, 0, 0.1)', 
                fill: true, 
                tension: 0.3 
            }, 
            // Lower Slice (Standard) -> ROSSO
            { 
                label: 'Standard (Lower/BestEffort)', 
                data: [], 
                borderColor: '#ff0000', 
                backgroundColor: 'rgba(255, 0, 0, 0.1)', 
                fill: true, 
                tension: 0.3 
            } 
        ]
    },
    options: { animation: false, responsive: true, scales: { y: { beginAtZero: true } } }
});

// Grafico 2: Slices
let sliceChart = new Chart(sCtx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [
            // Upper Slice -> VERDE
            { 
                label: 'Upper Slice (High Band)', 
                data: [], 
                borderColor: '#00cc00', 
                backgroundColor: '#00cc00',
                fill: false 
            }, 
            // Lower Slice -> ROSSO
            { 
                label: 'Lower Slice (Low Band)', 
                data: [], 
                borderColor: '#ff0000', 
                backgroundColor: '#ff0000',
                fill: false 
            }
        ]
    },
    options: { animation: false, responsive: true }
});

// Grafico 3: Bar Chart Switch
let perSwitchChart = new Chart(pCtx, {
    type: 'bar',
    data: {
        labels: [],
        datasets: [
            // Video/Upper -> VERDE
            { 
                label: 'Video Bytes (Upper)', 
                data: [], 
                backgroundColor: '#00cc00' 
            },
            // Standard/Lower -> ROSSO
            { 
                label: 'Standard Bytes (Lower)', 
                data: [], 
                backgroundColor: '#ff0000' 
            }
        ]
    },
    options: { animation: false, responsive: true }
});

async function tick(){
 try{
  const res = await fetch('/ui?data=1'); 
  const data = await res.json();

  // Aggiorna KPI
  document.getElementById('swCount').innerText = data.switch_count;
  document.getElementById('lastPoll').innerText = new Date(data.last_poll_at*1000).toLocaleTimeString();
  
  const ts = new Date().toLocaleTimeString();

  // Update Throughput
  throughputChart.data.labels.push(ts);
  throughputChart.data.datasets[0].data.push(data.throughput.video_mbps);
  throughputChart.data.datasets[1].data.push(data.throughput.be_mbps);
  
  if(throughputChart.data.labels.length > 30){ 
     throughputChart.data.labels.shift();
     throughputChart.data.datasets.forEach(d => d.data.shift())
  }
  throughputChart.update();

  // Update Slices
  sliceChart.data.labels.push(ts);
  sliceChart.data.datasets[0].data.push(data.slices.upper.bytes);
  sliceChart.data.datasets[1].data.push(data.slices.lower.bytes);
  
  if(sliceChart.data.labels.length > 30){ 
     sliceChart.data.labels.shift();
     sliceChart.data.datasets.forEach(d => d.data.shift())
  }
  sliceChart.update();

  // Update Switch Bars
  const swIds = Object.keys(data.by_switch).sort();
  perSwitchChart.data.labels = swIds.map(id => "S" + id);
  perSwitchChart.data.datasets[0].data = swIds.map(id => data.by_switch[id].video_bytes);
  perSwitchChart.data.datasets[1].data = swIds.map(id => data.by_switch[id].be_bytes);
  perSwitchChart.update();

 } catch(e){ console.error(e); }
}

setInterval(tick, 1000);
tick();
</script>
</body>
</html>"""
        return Response(content_type='text/html', body=html.encode('utf-8'))