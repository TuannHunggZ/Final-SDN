from mininet.topo import Topo

class MyTopo3(Topo):
    """
    Three subnets, three routers (switches), full routing topology.
    """

    def __init__(self):
        Topo.__init__(self)

        # Hosts in subnet 1
        h1 = self.addHost('h1', ip='10.0.1.2/24', defaultRoute='via 10.0.1.1')
        h2 = self.addHost('h2', ip='10.0.1.3/24', defaultRoute='via 10.0.1.1')

        # Hosts in subnet 2
        h3 = self.addHost('h3', ip='10.0.2.2/24', defaultRoute='via 10.0.2.1')
        h4 = self.addHost('h4', ip='10.0.2.3/24', defaultRoute='via 10.0.2.1')

        # Hosts in subnet 3
        h5 = self.addHost('h5', ip='10.0.3.2/24', defaultRoute='via 10.0.3.1')
        h6 = self.addHost('h6', ip='10.0.3.3/24', defaultRoute='via 10.0.3.1')

        # Routers (as switches)
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')

        # Host links
        self.addLink(h1, s1)
        self.addLink(h2, s1)

        self.addLink(h3, s2)
        self.addLink(h4, s2)

        self.addLink(h5, s3)
        self.addLink(h6, s3)

        # Router to router links
        self.addLink(s1, s2)
        self.addLink(s2, s3)

topos = { 'mytopo3': (lambda: MyTopo3()) }
