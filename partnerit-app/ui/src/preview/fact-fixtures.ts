// PREVIEW-ONLY: the facts of the preview's hosts (kb_facts), with the keys and the commands of the application's own
// collectors (crates/kb/src/collect). Names are in example.test, addresses are the documentation's, and a secret appears only
// as the marker the application would send.
//   web01   a whole Linux server: every group, tables longer than a page shows at once, a file system nearly full, a value
//           to be confirmed, a run that did not read everything, agents' facts (one in conflict, one agreeing, one from
//           another workstation with a marker) and one the person emptied;
//   db01    fewer facts, and two of people that differ from what was read (one entered here, one from the server);
//   mail01  a small device: a few facts, one run that stopped half-way, and what an agent learned in one session;
//   web02   a Windows server;
//   prod-eu, shop-aws (targets-mock.ts)  a Kubernetes cluster and a cloud account.
// Every other host has none.
import type { AgentFact, CollectedFact, CollectorRun, FactValue } from '../kb-api'

const hour = 3600_000
export const ago = (h: number) => new Date(Date.parse('2026-12-09T09:30:00.000Z') - h * hour).toISOString()
const REMOTE = '9e8d7c6b-0000-4000-8000-00000000c001'
const DEVICE = 'd3v1ce00-0000-4000-8000-000000000002'

const COMMANDS: Record<string, string> = {
  'linux.identity': "cat /etc/os-release; uname -s; uname -r; uname -m; uname -n; systemd-detect-virt; date -u -d \"$(uptime -s)\" '+%F %T'; timedatectl show -p Timezone --value",
  'linux.resources': "nproc; grep -m1 'model name' /proc/cpuinfo; grep -E '^(MemTotal|SwapTotal):' /proc/meminfo; df -PTk -x tmpfs -x devtmpfs; lsblk -bdno NAME,SIZE,TYPE",
  'linux.network': 'ip -o addr show; ip -o route show default; grep -E "^(nameserver|search)" /etc/resolv.conf',
  'linux.listening': 'ss -H -tulpn',
  'linux.packages': "dpkg-query -W -f='${Package} ${Version}\\n'",
  'linux.services': 'systemctl list-units --type=service --state=running --no-legend --plain; systemctl list-unit-files --type=service --state=enabled --no-legend --plain',
  'linux.containers': "docker ps -a --format '{{.Names}} {{.Image}} {{.State}}'; docker images -q | wc -l",
  'linux.updates': 'apt-get -s -o Debug::NoLocking=true upgrade',
  'linux.accounts': 'getent passwd; getent group sudo wheel',
  'linux.firewall': 'command -v nft iptables ufw; systemctl is-active nftables ufw firewalld; nft list ruleset',
  'linux.access': "sed -n '/^Port/p' /etc/ssh/sshd_config",
  'connection.ssh': 'ssh deploy@web01.example.test',
  'windows.identity': 'Get-CimInstance Win32_OperatingSystem | ConvertTo-Json -Compress',
  'windows.resources': 'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ConvertTo-Json -Compress',
  'windows.services': 'Get-Service | Select-Object Name,Status,StartType | ConvertTo-Json -Compress',
  'windows.firewall': 'Get-NetFirewallProfile | ConvertTo-Json -Compress',
  'k8s.config': 'kubectl config view --minify -o json',
  'k8s.identity': 'kubectl version -o json; kubectl get namespace kube-system -o jsonpath={.metadata.uid}',
  'k8s.classes': 'kubectl get storageclasses.storage.k8s.io -o go-template=<names and provisioners>',
  'k8s.namespaces': 'kubectl get namespace shop -o go-template=<name and state>',
  'k8s.workloads': 'kubectl get deployments,statefulsets,daemonsets,cronjobs -n shop -o go-template=<names and images>',
  'k8s.entry': 'kubectl get ingresses.networking.k8s.io -n shop -o go-template=<host names>',
  'aws.config': 'reads ~/.aws/config (profile names, region, sso_account_id, sso_role_name, role_arn) and the section names of ~/.aws/credentials; no command',
  'aws.identity': 'aws sts get-caller-identity; aws iam list-account-aliases --profile <profile> --region <region>',
  'aws.eks': 'aws eks list-clusters; aws eks describe-cluster --name <cluster> --profile <profile> --region <region>',
  'aws.resources': 'aws resourcegroupstaggingapi get-resources --tag-filters <tags of the system> --profile <profile> --region <region>',
}

/** `[key, value]` read by one collector `at` hours ago; the ids count on, so a test can name one. */
type Rows = [key: string, value: FactValue, extra?: Partial<CollectedFact>][]
function reader(prefix: string): { read: (collector: string, at: number, rows: Rows) => CollectedFact[] } {
  let n = 0
  return {
    read: (collector, at, rows) =>
      rows.map(([key, value, extra]) => ({ id: `${prefix}-${String(++n).padStart(2, '0')}`, key, value, collector, command: COMMANDS[collector]!, collected_at: ago(at), confidence: 'read' as const, origin: null, redacted: 0, ...extra })),
  }
}
const GB = 1024 ** 3
const run = (collector: string, at: number, complete = true): CollectorRun => ({ collector, command: COMMANDS[collector]!, collected_at: ago(at), complete, redacted: 0 })

const w = reader('fact-w01')
const web01 = [
  ...w.read('linux.listening', 1, [
    ['net.listen[tcp/22].addresses', ['0.0.0.0', '::']],
    ['net.listen[tcp/22].process', ['sshd']],
    ['net.listen[tcp/443].addresses', ['0.0.0.0', '::']],
    ['net.listen[tcp/443].process', ['nginx']],
    ['net.listen[tcp/80].addresses', ['0.0.0.0', '::']],
    ['net.listen[tcp/80].process', ['nginx']],
    ['net.listen[tcp/9000].addresses', ['127.0.0.1']],
    ['net.listen[tcp/9000].process', ['php-fpm8.2']],
    ['net.listen[tcp/6379].addresses', ['127.0.0.1', '::1']],
    ['net.listen[tcp/6379].process', ['redis-server']],
    ['net.listen[udp/323].addresses', ['127.0.0.1', '::1']],
    ['net.listen[udp/323].process', ['chronyd']],
  ]),
  ...w.read('linux.identity', 410, [
    ['host.name', 'web01'],
    ['host.fqdn', 'web01.example.test'],
    ['os.release.pretty_name', 'Debian GNU/Linux 12 (bookworm)'],
    ['os.release.version_id', '12'],
    ['os.release.version_codename', 'bookworm'],
    ['os.kernel.release', '6.1.0-28-amd64'],
    ['os.arch', 'x86_64'],
    ['virt.type', 'kvm'],
    ['host.boot_time', '2026-11-22 04:11:09'],
    ['time.zone', 'Europe/Warsaw'],
  ]),
  ...w.read('linux.resources', 1, [
    ['cpu.count', 4],
    ['cpu.model', 'AMD EPYC 7443P 24-Core Processor'],
    ['mem.total_bytes', 7.8 * GB],
    ['mem.swap_bytes', 2 * GB],
    ['fs[/].device', '/dev/vda1'],
    ['fs[/].type', 'ext4'],
    ['fs[/].size_bytes', 39 * GB],
    ['fs[/].use_percent', 61],
    ['fs[/var].device', '/dev/mapper/data-var'],
    ['fs[/var].type', 'xfs'],
    ['fs[/var].size_bytes', 118 * GB],
    ['fs[/var].use_percent', 93],
    ['fs[/boot/efi].device', '/dev/vda15'],
    ['fs[/boot/efi].type', 'vfat'],
    ['fs[/boot/efi].size_bytes', 0.12 * GB],
    ['fs[/boot/efi].use_percent', 9],
    ['disk[vda].size_bytes', 40 * GB],
    ['disk[vdb].size_bytes', 120 * GB],
  ]),
  ...w.read('linux.network', 410, [
    ['net.iface[eth0].ipv4', ['192.0.2.10/24']],
    ['net.iface[eth0].ipv6', ['2001:db8:10::10/64']],
    ['net.iface[docker0].ipv4', ['198.51.100.1/24']],
    ['net.route.default_ipv4', ['192.0.2.1 (eth0)']],
    ['net.dns.servers', ['192.0.2.53', '192.0.2.54']],
    ['net.dns.search', ['example.test']],
  ]),
  ...w.read('linux.packages', 72, [
    ['pkg.manager', 'dpkg'],
    ['pkg.count', 1184],
    ['pkg.version[nginx]', '1.22.1-9+deb12u3'],
    ['pkg.version[php8.2-fpm]', '8.2.29-1~deb12u1'],
    ['pkg.version[redis-server]', '5:7.0.15-1~deb12u4'],
    ['pkg.version[docker-ce]', '5:28.5.1-1~debian.12~bookworm'],
  ]),
  ...w.read(
    'linux.services',
    1,
    ['chrony', 'containerd', 'cron', 'docker', 'getty@tty1', 'nginx', 'php8.2-fpm', 'qemu-guest-agent', 'redis-server', 'rsyslog', 'ssh', 'systemd-journald', 'systemd-logind', 'systemd-udevd', 'unattended-upgrades'].flatMap((name): Rows => [
      [`svc[${name}].state`, 'running'],
      ...(/^systemd-/.test(name) ? [] : ([[`svc[${name}].enabled`, true]] as Rows)),
    ]),
  ),
  ...w.read('linux.containers', 1, [
    ['container.tools', ['docker']],
    ['container.docker.image_count', 9],
    ['container[shop-worker].image', 'registry.example.test/shop/worker:4.12.0'],
    ['container[shop-worker].state', 'running'],
    ['container[shop-worker].tool', 'docker'],
    ['container[shop-export].image', 'https://build:[REDACTED:password:1]@registry.example.test/shop/export:2.1', { redacted: 1 }],
    ['container[shop-export].state', 'exited'],
    ['container[shop-export].tool', 'docker'],
  ]),
  ...w.read('linux.updates', 1, [
    ['updates.pending_count', 7, { confidence: 'to_confirm' }],
    ['updates.source', 'apt cache'],
  ]),
  ...w.read('linux.accounts', 72, [
    ['accounts.login_shell_count', 4],
    ['accounts.group[sudo].member_count', 2],
  ]),
  ...w.read('linux.firewall', 1, [
    ['firewall.tools', ['iptables', 'nft']],
    ['firewall.active_services', ['none'], { origin: { from: 'server', device: DEVICE, remote_host: REMOTE, imported_at: ago(150) } }],
    ['firewall.nft_rule_count', 0],
  ]),
  ...w.read('linux.access', 1, [['access.ssh[22].port', 22]]),
  ...w.read('connection.ssh', 1, [
    ['access.ssh[22].account', 'deploy'],
    ['access.ssh[22].last_used', ago(1)],
  ]),
]

const d = reader('fact-d01')
const db01 = [
  ...d.read('linux.identity', 700, [
    ['host.name', 'db01'],
    ['os.release.pretty_name', 'Rocky Linux 9.5 (Blue Onyx)'],
    ['os.kernel.release', '5.14.0-503.14.1.el9_5.x86_64'],
    ['os.arch', 'x86_64'],
  ]),
  ...d.read('linux.resources', 20, [
    ['cpu.count', 8],
    ['mem.total_bytes', 31.2 * GB],
    ['fs[/].size_bytes', 70 * GB],
    ['fs[/].use_percent', 22],
    ['fs[/var/lib/pgsql].size_bytes', 500 * GB],
    ['fs[/var/lib/pgsql].use_percent', 71],
  ]),
  ...d.read('linux.listening', 20, [
    ['net.listen[tcp/22].addresses', ['0.0.0.0', '::']],
    ['net.listen[tcp/22].process', ['sshd']],
    ['net.listen[tcp/5432].addresses', ['192.0.2.11']],
    ['net.listen[tcp/5432].process', ['postgres']],
  ]),
  ...d.read('linux.services', 20, [
    ['svc[postgresql-16].state', 'running'],
    ['svc[postgresql-16].enabled', true],
    ['svc[sshd].state', 'running'],
    ['svc[sshd].enabled', true],
    ['svc[chronyd].state', 'running'],
  ]),
  ...d.read('linux.access', 20, [['access.ssh[22].port', 22]]),
  ...d.read('connection.ssh', 20, [['access.ssh[22].account', 'root']]),
]

const m = reader('fact-m01')
const mail01 = [
  ...m.read('linux.identity', 3, [
    ['host.name', 'edge-gw'],
    ['os.kernel.release', '5.15.167'],
    ['os.arch', 'aarch64'],
  ]),
  ...m.read('linux.resources', 3, [
    ['cpu.count', 4],
    ['mem.total_bytes', 0.96 * GB],
  ]),
  ...m.read('connection.ssh', 3, [
    ['access.ssh[22].port', 22],
    ['access.ssh[22].account', 'root'],
    ['access.ssh[22].last_used', ago(3)],
  ]),
]

const x = reader('fact-w02')
const web02 = [
  ...x.read('windows.identity', 5, [
    ['host.name', 'WEB02'],
    ['host.domain', 'example.test'],
    ['os.release.pretty_name', 'Microsoft Windows Server 2022 Standard'],
    ['os.build', '20348.2849'],
    ['os.arch', '64-bit'],
    ['virt.type', 'hypervisor present', { confidence: 'to_confirm' }],
  ]),
  ...x.read('windows.resources', 5, [
    ['cpu.count', 4],
    ['mem.total_bytes', 16 * GB],
    ['fs[C:].type', 'NTFS'],
    ['fs[C:].size_bytes', 126 * GB],
    ['fs[C:].use_percent', 48],
  ]),
  ...x.read('windows.services', 5, [
    ['svc[W3SVC].state', 'running'],
    ['svc[W3SVC].enabled', true],
    ['svc[Spooler].state', 'stopped'],
    ['svc[Spooler].enabled', false],
    ['svc[TermService].state', 'running'],
    ['svc[TermService].enabled', false],
  ]),
  ...x.read('windows.firewall', 5, [
    ['firewall.profile[Domain].enabled', true],
    ['firewall.profile[Private].enabled', true],
    ['firewall.profile[Public].enabled', false],
  ]),
]

const k = reader('fact-c01')
const prodEu = [
  ...k.read('k8s.identity', 6, [
    ['k8s.version', 'v1.31.4-eks-2d5f260'],
    ['k8s.distribution', 'eks'],
    ['k8s.uid', 'c1a5e000-0000-4000-8000-00000000d001'],
    ['k8s.ns.count', 23],
    ['k8s.cloud.account', '123456789012'],
    ['k8s.cloud.region', 'eu-west-1'],
  ]),
  ...k.read('k8s.classes', 6, [
    ['k8s.storageclass[gp3]', 'ebs.csi.aws.com, default, expandable'],
    ['k8s.storageclass[efs]', 'efs.csi.aws.com'],
    ['k8s.ingressclass[nginx].controller', 'k8s.io/ingress-nginx'],
    ['k8s.ingressclass[nginx].default', true],
  ]),
  ...k.read('k8s.namespaces', 6, [
    ['ns[shop].exists', true],
    ['ns[shop].workload_count', 4],
    ['ns[shop].host_count', 2],
    ['ns[shop-jobs].exists', true],
    ['ns[shop-jobs].workload_count', 1],
  ]),
  ...k.read('k8s.workloads', 6, [
    ['ns[shop].workload[deploy/web]', ['registry.example.test/shop/web:4.12.0']],
    ['ns[shop].workload[deploy/web].containers', ['web', 'nginx']],
    ['ns[shop].workload[deploy/web].owner', 'Helm'],
    ['ns[shop].workload[deploy/worker]', ['registry.example.test/shop/worker:4.12.0']],
    ['ns[shop].workload[deploy/worker].containers', ['worker']],
    ['ns[shop].workload[sts/cache]', ['redis:7.4']],
    ['ns[shop].workload[ds/logs]', 'unknown image', { confidence: 'to_confirm' }],
    ['ns[shop-jobs].workload[cron/export]', ['registry.example.test/shop/export:2.1']],
  ]),
  ...k.read('k8s.entry', 6, [
    ['ns[shop].host[shop.example.test]', ['web']],
    ['ns[shop].host[shop.example.test].via', 'ingress'],
    ['ns[shop].host[shop.example.test].class', 'nginx'],
    ['ns[shop].host[api.shop.example.test]', 'no service'],
    ['ns[shop].host[api.shop.example.test].via', 'ingress'],
  ]),
]

const a = reader('fact-a01')
const shopAws = [
  ...a.read('aws.identity', 8, [
    ['cloud.account', '123456789012'],
    ['cloud.alias', 'shop-production'],
    ['cloud.partition', 'aws'],
  ]),
  ...a.read('aws.eks', 8, [
    ['region[eu-west-1].resource[eks:cluster/prod-eu].arn', 'arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu'],
    ['region[eu-west-1].resource[eks:cluster/prod-eu].version', '1.31'],
    ['region[eu-west-1].resource[eks:cluster/prod-eu].created', '2026-02-11T08:00:00Z'],
  ]),
  ...a.read('aws.resources', 8, [
    ['region[eu-west-1].resource[rds:db/shop-main]', 'rds:eu-west-1:db:shop-main'],
    ['region[eu-west-1].resource[rds:db/shop-main].tags', ['system=shop', 'env=prod']],
    ['region[eu-west-1].resource[s3:shop-media]', 's3:::shop-media'],
    ['region[eu-west-1].resource[s3:shop-media].tags', ['system=shop']],
    ['region[eu-central-1].resource[s3:shop-backup]', 's3:::shop-backup'],
    ['region[eu-central-1].resource[s3:shop-backup].tags', ['system=shop', 'keep=7y']],
  ]),
]

const agentFact = (f: Omit<AgentFact, 'origin' | 'redacted' | 'system_id' | 'conflict' | 'collected_fact_id'> & Partial<AgentFact>): AgentFact => ({ origin: null, redacted: 0, system_id: null, conflict: false, collected_fact_id: null, ...f })
const CLAUDE = 'claude:7f3c9a10-0000-4000-8000-000000000001'
const inWeb01 = { protocol: 'ssh', session: 'ai-web01', author: CLAUDE }
const inGateway = { protocol: 'ssh', session: 'ai-edge-gw', author: 'claude:5b2d8e40-0000-4000-8000-000000000004', recorded_at: ago(3), basis: 'read from ubus and the files in /etc/config' }
const PERSON = { protocol: 'other', session: null, basis: 'entered in the Systems view' }
const FROM_SERVER = { from: 'server' as const, device: DEVICE, remote_host: REMOTE }

export interface HostFactSet {
  collected: CollectedFact[]
  agent: AgentFact[]
  runs: CollectorRun[]
}

/** By host id; `systems` are the ids of the systems a fact may belong to. */
export function factSets(id: { web01: string; db01: string; mail01: string; web02: string; prodEu: string; shopAws: string; shop: string; billing: string }): Record<string, HostFactSet> {
  return {
    [id.web01]: {
      collected: web01,
      agent: [
        agentFact({ ...inWeb01, id: 'afact-0001', key: 'app.reverse_proxy', subject: 'service', value: 'nginx in front of php8.2-fpm', basis: 'read /etc/nginx/sites-enabled/shop', recorded_at: ago(3) }),
        agentFact({
          id: 'afact-0002',
          key: 'net.listen[tcp/443].process',
          subject: 'port',
          value: ['haproxy'],
          basis: 'the load balancer page names haproxy as the backend',
          protocol: 'web',
          session: 'ai-web-admin-example-test',
          author: 'copilot:2c4e6a80-0000-4000-8000-000000000002',
          recorded_at: ago(26),
          system_id: id.shop,
          conflict: true,
          collected_fact_id: 'fact-w01-04',
        }),
        agentFact({ ...inWeb01, id: 'afact-0003', key: 'os.release.pretty_name', subject: 'os', value: 'Debian GNU/Linux 12 (bookworm)', basis: 'the login banner of the console', recorded_at: ago(3), collected_fact_id: 'fact-w01-15' }),
        agentFact({
          id: 'afact-0004',
          key: 'app.payment_settings',
          subject: 'config',
          value: '/etc/billing/env holds DB_PASSWORD=[REDACTED:password:1]',
          basis: 'read by an administrator of another workstation',
          protocol: 'ssh',
          session: null,
          author: 'claude:9a1b2c30-0000-4000-8000-000000000003',
          recorded_at: ago(200),
          system_id: id.billing,
          origin: { ...FROM_SERVER, imported_at: ago(150) },
          redacted: 1,
        }),
        agentFact({ ...inWeb01, id: 'afact-0008', key: 'app.database_host', subject: 'dependency', value: 'db01.example.test:5432', basis: 'read /srv/shop/.env', recorded_at: ago(3) }),
        agentFact({ ...inWeb01, id: 'afact-0009', key: 'app.role', subject: 'role', value: 'front end of the shop: static files, checkout, image resizing', basis: 'read /etc/nginx/sites-enabled/shop', recorded_at: ago(3) }),
        // The person emptied the account of a way in.
        agentFact({ ...PERSON, id: 'afact-0005', key: 'access.ssh[2222].account', subject: 'config', value: '', author: 'user:alice.example', recorded_at: ago(2) }),
      ],
      runs: [...['identity', 'resources', 'network', 'listening', 'services', 'containers', 'accounts', 'firewall', 'access'].map((c) => run(`linux.${c}`, 1)), run('linux.packages', 72), run('linux.updates', 1, false)],
    },
    [id.db01]: {
      collected: db01,
      agent: [
        agentFact({ ...PERSON, id: 'afact-0006', key: 'access.ssh[22].port', subject: 'network', value: 2222, author: 'user:alice.example', recorded_at: ago(2), conflict: true, collected_fact_id: db01.find((f) => f.key === 'access.ssh[22].port')!.id }),
        agentFact({ ...PERSON, id: 'afact-0007', key: 'access.ssh[22].account', subject: 'network', value: 'deploy', author: 'user:bob.example', recorded_at: ago(30), origin: { ...FROM_SERVER, imported_at: ago(28) }, conflict: true, collected_fact_id: db01.find((f) => f.key === 'access.ssh[22].account')!.id }),
      ],
      runs: ['identity', 'resources', 'listening', 'services', 'access'].map((c) => run(`linux.${c}`, 20)),
    },
    [id.mail01]: {
      collected: mail01,
      agent: [
        agentFact({ ...inGateway, id: 'afact-0101', key: 'os', subject: 'os', value: 'OpenWrt 24.10.0, r28427' }),
        agentFact({ ...inGateway, id: 'afact-0102', key: 'hardware.board', subject: 'hardware', value: 'Example Router AX, 256 MB flash' }),
        agentFact({ ...inGateway, id: 'afact-0103', key: 'network.wan_interface', subject: 'network', value: 'wan, DHCP, behind the provider’s modem' }),
        agentFact({ ...inGateway, id: 'afact-0104', key: 'network.lan_bridge', subject: 'network', value: 'br-lan 192.0.2.1/24, ports lan1 to lan4' }),
        agentFact({ ...inGateway, id: 'afact-0105', key: 'service.dns', subject: 'service', value: 'dnsmasq, forwards to 192.0.2.53' }),
        agentFact({ ...inGateway, id: 'afact-0106', key: 'role', subject: 'role', value: 'router and Wi-Fi of the branch office' }),
      ],
      runs: [run('linux.identity', 3), run('linux.resources', 3, false)],
    },
    [id.web02]: { collected: web02, agent: [], runs: ['identity', 'resources', 'services', 'firewall'].map((c) => run(`windows.${c}`, 5)) },
    [id.prodEu]: {
      collected: prodEu,
      agent: [agentFact({ id: 'afact-0201', key: 'cluster.release_process', subject: 'config', value: 'Helm chart shop, released by the pipeline of the repository shop-deploy', basis: 'read the annotations of deploy/web', protocol: 'local', session: 'term-3', author: CLAUDE, recorded_at: ago(5) })],
      runs: ['config', 'identity', 'classes', 'namespaces', 'workloads', 'entry'].map((c) => run(`k8s.${c}`, 6)),
    },
    [id.shopAws]: { collected: shopAws, agent: [], runs: ['config', 'identity', 'eks', 'resources'].map((c) => run(`aws.${c}`, 8)) },
  }
}
