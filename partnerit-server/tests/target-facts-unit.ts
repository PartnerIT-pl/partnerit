// Unit checks of how the pages read the facts of clusters and cloud accounts (app/utils/target-facts.ts): the keys the
// collectors write, one row per thing, and the words made of their values. Run by tests/e2e.sh as
// `npx tsx tests/target-facts-unit.ts`; prints one PASS/FAIL line per assertion, exits 1 on a failure.
import { contentsOf, factName, managerOf, placeOf, resourceOf, storageClassOf, syncOf, workloadOf } from '../app/utils/target-facts'
import type { Fact } from '../app/utils/api-types'
import en from '../i18n/locales/en.json'

let fails = 0
const check = (ok: boolean, message: string, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${message}${!ok && detail ? ` (${detail})` : ''}`)
  if (!ok) fails++
}
const fact = (key: string, value: unknown): Fact => ({ fact_id: key, key, value }) as Fact

const keys = [
  'k8s.version', 'k8s.distribution', 'k8s.uid', 'k8s.ns.count', 'k8s.cloud.account', 'k8s.cloud.record', 'k8s.cloud.cluster', 'k8s.cloud.region', 'k8s.cloud.service', 'cloud.account', 'cloud.partition', 'cloud.alias', 'cloud.tenant',
  'k8s.storageclass[gp3]', 'k8s.ingressclass[nginx].controller', 'k8s.ingressclass[nginx].default', 'k8s.api[argoproj.io].kinds',
  'ns[shop].exists', 'ns[shop].purpose', 'ns[shop].workload_count', 'ns[shop].host_count', 'ns[shop].workload[deploy/web]', 'ns[shop].workload[deploy/web].containers', 'ns[shop].workload[deploy/web].owner',
  'ns[shop].gitops[flux:apps/shop]', 'ns[shop].gitops[argocd:shop].path', 'ns[shop].gitops[argocd:shop].automated', 'ns[shop].gitops[argocd:shop].self_heal', 'ns[shop].gitops[flux:apps/shop].suspended',
  'ns[shop].host[*.shop.example.test]', 'ns[shop].host[shop.example.test].via', 'ns[shop].host[shop.example.test].class',
  'region[eu-central-1].resource[eks:cluster/prod].arn', 'region[eu-central-1].resource[eks:cluster/prod].version', 'region[eu-central-1].resource[eks:cluster/prod].endpoint', 'region[eu-central-1].resource[eks:cluster/prod].created', 'region[eu-central-1].resource[eks:cluster/prod].tags',
  'region[eu-central-1].resource[rds:db/shop-main]', 'region[eu-central-1].resource[rds:db/shop-main].tags',
]
const names = en.knowledge.factName as Record<string, string>
check(keys.every((key) => factName(key) !== null && names[factName(key)!]), 'every key the collectors write has a name in the catalogue', keys.filter((key) => !names[factName(key) ?? '']).join())
check(['owner', 'ns[shop].workload[deploy/web].color', 'ns[shop].resource[x]', 'region[eu].workload[x]', 'net.hostname', 'ns[].exists', 'constructor'].every((key) => placeOf(key) === null && factName(key) === null), 'a key of no known shape has no name: the page shows the key')

const contents = contentsOf([
  fact('ns[shop].workload[deploy/web10].owner', 'helm:web'), fact('ns[shop].workload[deploy/web2]', ['web:2']), fact('ns[shop].workload[deploy/web10]', ['web:10']), fact('ns[billing].workload[deploy/web2]', ['web:2']),
  fact('region[eu].resource[eks:cluster/a].version', '1.37'), fact('region[eu].resource[rds:db/a]', 'rds'), fact('cloud.account', '1'), fact('owner', 'the shop team'), fact('access.k8s[x].state', 'ok'),
])
const workloads = contents.groups.find((group) => group.family === 'workload')!.rows
check(workloads.map((row) => `${row.part}/${row.name}`).join() === 'billing/deploy/web2,shop/deploy/web2,shop/deploy/web10', 'the facts of one thing are one row; rows stand by namespace and by name, numbers in their order', workloads.map((row) => row.id).join())
check(Object.keys(workloads[2]!.facts).sort().join() === ',owner' && contents.groups.map((group) => group.family).join() === 'workload,eks,resource', 'a row has each property once; an EKS cluster is not among the resources')
check(contents.about.length === 1 && contents.other.map((one) => one.key).join() === 'owner', 'facts of the whole record and unknown keys are kept; access entries are left to their own table')

check(managerOf('argocd:shop').tool === 'Argo CD' && managerOf('flux-helm:apps/shop').name === 'apps/shop' && managerOf('someone').tool === null, 'what manages a workload is said by the name of the tool')
check(workloadOf('sts/redis').kind === 'StatefulSet' && workloadOf('sts/redis').name === 'redis' && workloadOf('other/x').kind === null && workloadOf('other/x').name === 'other/x', 'a workload is said by its kind')
check(resourceOf('rds:db/shop-main').service === 'rds' && resourceOf('rds:db/shop-main').name === 'db/shop-main', 'a resource is split from its service')
const storage = storageClassOf('ebs.csi.aws.com, default, expandable')
check(storage.driver === 'ebs.csi.aws.com' && storage.isDefault && storage.expandable && !storageClassOf('efs.csi.aws.com').isDefault, 'a storage class is split into its driver and properties')
const sync = (facts: Record<string, unknown>) => syncOf(Object.fromEntries(Object.entries(facts).map(([key, value]) => [key, fact(key, value)])))
check(sync({ automated: true, self_heal: true }) === 'healing' && sync({ automated: true, self_heal: false }) === 'automated' && sync({ automated: false }) === 'manual' && sync({ suspended: true }) === 'suspended' && sync({ suspended: false }) === 'running' && sync({}) === null, 'what happens to a manual change follows from the properties of the application')
const aks = placeOf('region[westeurope].resource[aks:cluster/prod-aks].version')
check(aks?.family === 'eks' && aks.name === 'aks:cluster/prod-aks' && placeOf('cloud.tenant')?.family === 'about' && placeOf('k8s.cloud.service')?.family === 'about', 'an AKS cluster shares the family of an EKS cluster; the tenant and the service of a cluster are facts of the record')
const gke = placeOf('region[europe-west1].resource[gke:cluster/prod-gke].endpoint')
check(gke?.family === 'eks' && gke.name === 'gke:cluster/prod-gke' && gke.part === 'europe-west1' && placeOf('region[europe-west1].resource[compute:instances/europe-west1-b/web-1].tags')?.family === 'resource', 'a GKE cluster shares the family of an EKS cluster; an instance is a resource with its zone in its name')
process.exit(fails ? 1 : 0)
