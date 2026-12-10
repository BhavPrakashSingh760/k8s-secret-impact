import sys
sys.path.insert(0, "/home/bhas/work/csowas-manage-infra/tools/secrets/k8s-secret-impact")
from secret_impact import logging_utils as log
log.configure("ERROR")
from secret_impact.cluster_discovery import KubectlClient

res = {}
for mode in ("kubectl", "proxy"):
    c = KubectlClient("", "", 120, 4, retries=1, api_mode=mode)
    assert not c.start_transport()
    items, err = c.get_json("jobs.batch", namespace="appconnect")
    assert not err, err
    res[mode] = {i["metadata"]["name"]: ((i.get("status") or {}).get("active"),
                                         [o.get("kind") for o in i["metadata"].get("ownerReferences", [])],
                                         i.get("kind"), i.get("apiVersion"))
                 for i in items}
    c.close()
print("kubectl jobs:", len(res["kubectl"]), "proxy jobs:", len(res["proxy"]))
print("identical:", res["kubectl"] == res["proxy"])
for k in sorted(set(res["kubectl"]) | set(res["proxy"])):
    if res["kubectl"].get(k) != res["proxy"].get(k):
        print("DIFF", k, res["kubectl"].get(k), res["proxy"].get(k))
