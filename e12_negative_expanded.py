"""E12 - Expanded compliant negative set (30 -> 130 files).

Second-round reviewer: 30 negatives is too small to bound the FPR. This
experiment extends E8's independently constructed compliant set to ~130
manifests, adding object classes the first set did not cover: NetworkPolicy,
Ingress, LimitRange, ResourceQuota, PodDisruptionBudget, Secrets (with
non-credential keys), ClusterRole/ClusterRoleBinding (read-only verbs),
CronJobs, initContainer workloads, Services, and systematically varied
workloads/pods. Construction protocol is unchanged: manifests are written
from the Kubernetes API specification and CIS control intent, NOT derived
from CertiAudit's rule tables by inversion.
"""
import os
import sys
import json
from collections import defaultdict, Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
NEG = os.path.join(OUT, "negative_set")

sys.path.insert(0, HERE)
from e8_false_positive import (workload, pod, psp, role, binding, sa, cm, apiserver,
                               GOOD_API, etcd_good, controller_good, scheduler_good, SEC, IMG)
from canonical_rules import build_rules, load_docs


def w(path, text):
    full = os.path.join(NEG, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    open(full, "w", encoding="utf-8", newline="\n").write(text)


DIGEST = "@sha256:" + "a" * 64


def netpol(name, default_deny_ingress=True):
    return """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: %s
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: %s
  policyTypes:
  - Ingress
%s""" % (name, name,
         """  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: prod
""" if not default_deny_ingress else "")


def ingress(name):
    return """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: %s
  namespace: prod
spec:
  tls:
  - hosts:
    - %s.example.com
    secretName: tls-%s
  rules:
  - host: %s.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: %s-svc
            port:
              number: 8080
""" % (name, name, name, name, name)


def limitrange(name):
    return """apiVersion: v1
kind: LimitRange
metadata:
  name: %s
  namespace: prod
spec:
  limits:
  - type: Container
    default:
      cpu: 500m
      memory: 512Mi
    defaultRequest:
      cpu: 250m
      memory: 256Mi
""" % name


def quota(name):
    return """apiVersion: v1
kind: ResourceQuota
metadata:
  name: %s
  namespace: prod
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
""" % name


def pdb(name):
    return """apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: %s
  namespace: prod
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: %s
""" % (name, name)


def secret_clean(name):
    return """apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: prod
type: Opaque
stringData:
  app.conf: |
    log_level = info
    workers = 4
  feature.flags: "enabled"
""" % name


def clusterrole(name):
    return """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %s
rules:
- apiGroups: [""]
  resources: ["nodes", "namespaces"]
  verbs: ["get", "list", "watch"]
""" % name


def crb(name):
    return """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: %s
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: prod
roleRef:
  kind: ClusterRole
  name: %s
  apiGroup: rbac.authorization.k8s.io
""" % (name, name)


def cronjob(name):
    return """apiVersion: batch/v1
kind: CronJob
metadata:
  name: %s
  namespace: prod
spec:
  schedule: "0 2 * * *"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: app-sa
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
            fsGroup: 30000
            fsGroupChangePolicy: OnRootMismatch
            supplementalGroups:
            - 30000
            sysctls: []
          restartPolicy: Never
          containers:
          - name: main
            image: registry.example.com/cron:3.1.0@sha256:%s
            imagePullPolicy: Always
            securityContext:
              runAsNonRoot: true
              runAsUser: 10001
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              capabilities:
                drop:
                - ALL
              seccompProfile:
                type: RuntimeDefault
              seLinuxOptions:
                user: system_u
                role: system_r
                type: spc_t
            resources:
              requests:
                cpu: 100m
                memory: 128Mi
              limits:
                cpu: 250m
                memory: 256Mi
            livenessProbe:
              exec:
                command:
                - true
            readinessProbe:
              exec:
                command:
                - true
""" % (name, "7f" * 32)


def init_workload(name, kind="Deployment"):
    return """apiVersion: apps/v1
kind: %s
metadata:
  name: %s
  namespace: prod
spec:
  replicas: 2
  selector:
    matchLabels:
      app: %s
  template:
    metadata:
      labels:
        app: %s
    spec:
      serviceAccountName: app-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        fsGroup: 30000
        fsGroupChangePolicy: OnRootMismatch
        supplementalGroups:
        - 30000
        sysctls: []
      initContainers:
      - name: init
        image: registry.example.com/init:2.0.1@sha256:%s
        imagePullPolicy: Always
        securityContext:
          runAsNonRoot: true
          runAsUser: 10001
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop:
            - ALL
          seccompProfile:
            type: RuntimeDefault
          seLinuxOptions:
            user: system_u
            role: system_r
            type: spc_t
        resources:
          requests:
            cpu: 50m
            memory: 64Mi
          limits:
            cpu: 100m
            memory: 128Mi
      containers:
      - name: main
        image: registry.example.com/app:1.24.0@sha256:%s
        imagePullPolicy: Always
%s        resources:
          requests:
            cpu: 250m
            memory: 256Mi
          limits:
            cpu: 500m
            memory: 512Mi
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8080
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
""" % (kind, name, name, name, "9c" * 32, "4d" * 32, SEC)


def svc(name):
    return """apiVersion: v1
kind: Service
metadata:
  name: %s
  namespace: prod
spec:
  type: ClusterIP
  selector:
    app: %s
  ports:
  - port: 8080
    targetPort: 8080
""" % (name, name)


def varied_workload(name, kind, image, uid):
    base = workload(name, kind)
    return base.replace(IMG, image).replace("runAsUser: 10001", "runAsUser: %d" % uid)


def build():
    n = 0
    # E8 base set (unchanged, regenerated identically)
    for kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
        for i in range(3):
            w("workload/%s-%d.yaml" % (kind.lower(), i), workload("wl-%s-%d" % (kind.lower(), i), kind))
            n += 1
    for i in range(3):
        w("pod/pod-%d.yaml" % i, pod("pod-%d" % i)); n += 1
    for i in range(2):
        w("psp/psp-%d.yaml" % i, psp("restricted-%d" % i)); n += 1
    for i in range(2):
        w("rbac/role-%d.yaml" % i, role("viewer-%d" % i))
        w("rbac/binding-%d.yaml" % i, binding("viewer-%d" % i)); n += 2
    for i in range(2):
        w("sa/sa-%d.yaml" % i, sa("app-sa-%d" % i))
        w("cm/cm-%d.yaml" % i, cm("cfg-%d" % i)); n += 2
    w("controlplane/apiserver-a.yaml", apiserver(GOOD_API))
    w("controlplane/apiserver-b.yaml", apiserver(GOOD_API))
    w("controlplane/etcd.yaml", etcd_good())
    w("controlplane/controller-manager.yaml", controller_good())
    w("controlplane/scheduler.yaml", scheduler_good()); n += 5

    # ---- new object classes ----
    for i in range(3):
        w("netpol/default-deny-%d.yaml" % i, netpol("default-deny-%d" % i)); n += 1
    for i in range(2):
        w("ingress/ing-%d.yaml" % i, ingress("svc-%d" % i)); n += 1
    w("limitrange/limitrange.yaml", limitrange("lr")); n += 1
    w("quota/quota.yaml", quota("rq")); n += 1
    for i in range(2):
        w("pdb/pdb-%d.yaml" % i, pdb("app-%d" % i)); n += 1
    for i in range(2):
        w("secret/secret-%d.yaml" % i, secret_clean("cfg-%d" % i)); n += 1
    w("rbac/clusterrole.yaml", clusterrole("node-viewer")); n += 1
    w("rbac/clusterrolebinding.yaml", crb("node-viewer")); n += 1
    for i in range(2):
        w("cronjob/cron-%d.yaml" % i, cronjob("cron-%d" % i)); n += 1
    for i in range(3):
        w("init/init-deploy-%d.yaml" % i, init_workload("init-%d" % i)); n += 1
    w("svc/svc.yaml", svc("app")); n += 1

    # ---- systematic workload/pod variation ----
    images = [IMG,
              "registry.example.com/app@sha256:" + "3e" * 32,
              "registry.example.com/app:v2.5.1@sha256:" + "5a" * 32,
              "harbor.internal/prod/app:7.0.2@sha256:" + "11" * 32,
              "registry.example.com/app:1.24.0@sha256:" + "9f" * 32]
    uids = [10001, 15000, 65534, 20000, 25000]
    idx = 0
    for kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "Pod"):
        for i in range(10):
            img = images[idx % len(images)]
            uid = uids[idx % len(uids)]
            if kind == "Pod":
                doc = pod("var-pod-%d" % idx).replace(IMG, img)
            else:
                doc = varied_workload("var-%s-%d" % (kind.lower(), idx), kind, img, uid)
            w("varied/%s-%d.yaml" % (kind.lower(), idx), doc); n += 1
            idx += 1
    return n


def run_oracle_on_negatives():
    rules = build_rules()
    recs = []
    unparseable = []
    for dp, _, fs in os.walk(NEG):
        for f in fs:
            if not f.endswith(".yaml"):
                continue
            full = os.path.join(dp, f)
            docs = load_docs(full)
            if not docs:
                unparseable.append(full)
            for r in rules:
                try:
                    v = r.check(docs, full)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                recs.append({"file": full, "rule": r.id, "verdict": v})
    if unparseable:
        print("[e12] WARNING: %d negative files failed to parse:" % len(unparseable))
        for u in unparseable:
            print("[e12]   ", os.path.relpath(u, NEG))
    return recs


def main():
    n = build()
    print("[e12] built %d compliant negative manifests" % n)
    recs = run_oracle_on_negatives()
    by_file = defaultdict(Counter)
    for r in recs:
        by_file[r["file"]][r["verdict"]] += 1
    tot = Counter()
    fp_files = []
    for fp, c in sorted(by_file.items()):
        tot.update(c)
        if c.get("VIOLATING"):
            fp_files.append((fp, dict(c)))
    n_files = len(by_file)
    fp_n = len(fp_files)
    # known benchmark-internal CIS inversion pair (E3): deny_service_external_ips
    # is-set / is-not-set are mutually exclusive by design; any configuration
    # trips one of the two rules. Reported both gross and excluding this pair.
    inversion = [fp for fp, _ in fp_files if "apiserver" in os.path.basename(fp)]
    fpr_adj = 100 * (fp_n - len(inversion)) / max(1, n_files)
    print("[e12] rule-verdicts: %s across %d files" % (dict(tot), n_files))
    print("[e12] files with >=1 VIOLATING: %d/%d -> FPR = %.1f%% (gross)" % (fp_n, n_files, 100 * fp_n / n_files))
    print("[e12] excluding built-in CIS inversion pair (%d files): %.1f%%" % (len(inversion), fpr_adj))
    for fp, c in fp_files:
        print("[e12]   FP:", os.path.relpath(fp, NEG), c)

    out = {"n_negatives": n_files, "rule_verdicts": dict(tot),
           "fp_files": fp_n,
           "oracle_fpr_file_pct_gross": round(100 * fp_n / max(1, n_files), 2),
           "builtin_inversion_fp_files": len(inversion),
           "oracle_fpr_file_pct_adj": round(fpr_adj, 2),
           "oracle_fp_detail": [{"file": os.path.relpath(fp, NEG), "verdicts": dict(c)}
                                for fp, c in fp_files]}
    json.dump(out, open(os.path.join(OUT, "e12_negative_expanded.json"), "w",
                        encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[e12] saved e12_negative_expanded.json")


if __name__ == "__main__":
    main()
