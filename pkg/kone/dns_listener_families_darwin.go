package kone

func configureDNSListenerFamilies(d *DNS) {
	d.server.Net, d.tcpServer.Net = "udp4", "tcp4"
}
