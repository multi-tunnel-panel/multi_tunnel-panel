import unittest
from node_agent import merge_singbox, wg_config, openvpn_config, build_singbox_outbounds

class DriverTests(unittest.TestCase):
    def test_singbox_merge_preserves_existing_and_adds_dns(self):
        old={'inbounds':[{'type':'mixed','tag':'in'}], 'outbounds':[{'type':'direct','tag':'direct'},{'type':'socks','tag':'mt-old'}], 'route':{'rules':[{'domain':['example.com'],'outbound':'direct'}]}}
        items=[{'id':7,'type':'dns','config':{'servers':['https://1.1.1.1/dns-query']}},{'id':8,'type':'socks','config':{'server':'127.0.0.1','server_port':1080}}]
        new=merge_singbox(old,items)
        self.assertEqual(new['inbounds'],old['inbounds'])
        self.assertEqual(new['outbounds'][0]['tag'],'direct')
        self.assertEqual(new['outbounds'][1]['tag'],'mt-8')
        self.assertEqual(new['dns']['servers'][0]['tag'],'mt-dns-7-0')
        self.assertEqual(new['route']['rules'][0]['action'],'hijack-dns')
    def test_wireguard_build(self):
        conf=wg_config({'interface':{'private_key':'abc','address':['10.0.0.2/32']},'peers':[{'public_key':'xyz','endpoint':'vpn.test:51820','allowed_ips':['0.0.0.0/0']}]})
        self.assertIn('[Interface]',conf); self.assertIn('[Peer]',conf); self.assertIn('AllowedIPs = 0.0.0.0/0',conf)
    def test_openvpn_build_and_reject_script(self):
        conf=openvpn_config({'config_text':'client\nremote vpn.test 1194\nproto udp\n'})
        self.assertIn('remote vpn.test 1194',conf)
        with self.assertRaises(ValueError): openvpn_config({'config_text':'client\nremote vpn.test 1194\nup /tmp/a.sh\n'})
    def test_singbox_outbound_tag(self):
        out=build_singbox_outbounds([{'id':3,'type':'socks','config':{'server':'localhost','server_port':1080}}])
        self.assertEqual(out[0]['tag'],'mt-3')

if __name__=='__main__': unittest.main()
