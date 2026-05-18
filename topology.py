from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel, info

# Configurazioni Parametri di Rete AGGIORNATI
BW_ACCESS = 100       # Banda link di accesso (invariata)
BW_SLICE_FAST = 10    # MODIFICATO: Da 15 a 10 Mbps
BW_SLICE_SLOW = 1     # MODIFICATO: Da 2 a 1 Mbps

# Nota: Le variabili DELAY sono state rimosse perché non più utilizzate

class NetworkSlicingTopo(Topo):    
    def build(self):
        info("___ Creazione Host e Switch ___\n")
        h1 = self.addHost('h1', mac='00:00:00:00:00:01', ip='10.0.0.1/24')
        h2 = self.addHost('h2', mac='00:00:00:00:00:02', ip='10.0.0.2/24')
        h3 = self.addHost('h3', mac='00:00:00:00:00:03', ip='10.0.0.3/24')
        h4 = self.addHost('h4', mac='00:00:00:00:00:04', ip='10.0.0.4/24')

        s1 = self.addSwitch('s1', dpid='0000000000000001', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', dpid='0000000000000002', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', dpid='0000000000000003', protocols='OpenFlow13')
        s4 = self.addSwitch('s4', dpid='0000000000000004', protocols='OpenFlow13')
        
        info("___ Creazione Link di Accesso (Host <-> Switch) ___\n")
        # H1 -> S1 (porta 1)
        self.addLink(h1, s1, port1=1, port2=1, bw=BW_ACCESS)
        # H2 -> S1 (porta 2)
        self.addLink(h2, s1, port1=1, port2=2, bw=BW_ACCESS)
        # H3 -> S4 (porta 1)
        self.addLink(h3, s4, port1=1, port2=1, bw=BW_ACCESS)
        # H4 -> S4 (porta 2)
        self.addLink(h4, s4, port1=1, port2=2, bw=BW_ACCESS)

        info("___ Creazione Core Network (Slicing) ___\n")
        
        # 1. UPPER SLICE (High Performance - 10 Mbps)
        # Rimosso parametro delay
        self.addLink(s1, s2, port1=3, port2=1, bw=BW_SLICE_FAST)
        self.addLink(s2, s4, port1=2, port2=3, bw=BW_SLICE_FAST)

        # 2. LOWER SLICE (Best Effort - 1 Mbps)
        # Rimosso parametro delay
        self.addLink(s1, s3, port1=4, port2=1, bw=BW_SLICE_SLOW)
        self.addLink(s3, s4, port1=2, port2=4, bw=BW_SLICE_SLOW)

def start_network():
    setLogLevel('info')
    
    topo = NetworkSlicingTopo()
    # Utilizziamo ancora TCLink per poter limitare la banda (bw)
    net = Mininet(
        topo=topo,
        link=TCLink,
        switch=OVSKernelSwitch,
        controller=lambda name: RemoteController(name, ip='127.0.0.1', port=6653)
    )
    
    info(">>> Avvio della rete Mininet...\n")
    net.start()
    
    info(">>> Rete attiva! Digita 'exit' per chiudere o usa i comandi Mininet.\n")
    CLI(net)
    
    info(">>> Arresto della rete...\n")
    net.stop()

if __name__ == '__main__':
    start_network()