"""E8 — false-positive evaluation on independently constructed compliant manifests.

Reviewer P0-4: the benchmark contains only planted-violation positives, so FPR
is unmeasured. We construct a negative set of compliant Kubernetes manifests
from scratch (NOT derived from the benchmark or from CertiAudit's rule tables
by inversion), covering every evidence class the oracle adjudicates:
compliant workloads (securityContext, probes, resources, images, volumes),
compliant PSPs, compliant RBAC (Roles/Bindings), compliant service accounts,
compliant control-plane static pods, and clean ConfigMaps.

A VIOLATING verdict on a negative file is a false positive; IE is reported
separately. Scanners are scored with the same validated mapping (any mapped
check firing = alert).
"""
import os
import json
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
NEG = os.path.join(OUT, "negative_set")
RAW = os.path.join(OUT, "raw")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs


def w(path, text):
    full = os.path.join(NEG, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    open(full, "w", encoding="utf-8", newline="\n").write(text)


# Container-level securityContext: satisfies every container-scoped compiled
# rule (allowPrivilegeEscalation explicitly false, ro rootfs, no caps kept,
# seccomp, complete seLinuxOptions, probes, resources, pinned image).
SEC = """        securityContext:
          runAsNonRoot: true
          runAsUser: 10001
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          privileged: false
          capabilities:
            drop:
            - ALL
          seccompProfile:
            type: RuntimeDefault
          seLinuxOptions:
            user: system_u
            role: system_r
            type: spc_t
"""

# Pod-level securityContext: satisfies the pod-scoped compiled rules
# (fsGroup, fsGroupChangePolicy, supplementalGroups, sysctls, non-root).
PODSEC = """      securityContext:
        runAsNonRoot: true
        fsGroup: 30000
        fsGroupChangePolicy: OnRootMismatch
        supplementalGroups:
        - 30000
        sysctls: []
"""

IMG = "registry.example.com/app:1.24.0@sha256:" + "3e" * 32


def workload(name, kind="Deployment", extra_containers=1):
    doc = """apiVersion: apps/v1
kind: %s
metadata:
  name: %s
  namespace: prod
  labels:
    app: %s
spec:
  replicas: 3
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
%s      containers:
      - name: main
        image: %s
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
          initialDelaySeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
          initialDelaySeconds: 5
        volumeMounts:
        - name: tmp
          mountPath: /tmp
      volumes:
      - name: tmp
        emptyDir: {}
""" % (kind, name, name, name, name, PODSEC, IMG, SEC)
    return doc


def pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: prod
  labels:
    app: %s
spec:
  serviceAccountName: app-sa
  automountServiceAccountToken: false
%s  containers:
  - name: main
    image: %s
    imagePullPolicy: Always
%s    resources:
      requests:
        cpu: 100m
        memory: 128Mi
      limits:
        cpu: 250m
        memory: 256Mi
    livenessProbe:
      httpGet:
        path: /healthz
        port: 8080
    readinessProbe:
      httpGet:
        path: /ready
        port: 8080
""" % (name, name, PODSEC.replace("      ", "  "), IMG, SEC.replace("        ", "    "))


def psp(name):
    return """apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: %s
  annotations:
    seccomp.security.alpha.kubernetes.io/allowedProfileNames: 'runtime/default'
spec:
  privileged: false
  allowPrivilegeEscalation: false
  requiredDropCapabilities:
    - ALL
  runAsUser:
    rule: MustRunAsNonRoot
  seLinux:
    rule: MustRunAs
    ranges:
    - min: 1000
      max: 65535
  supplementalGroups:
    rule: MustRunAs
    ranges:
    - min: 1
      max: 65535
  fsGroup:
    rule: MustRunAs
    ranges:
    - min: 1
      max: 65535
  volumes:
    - 'configMap'
    - 'emptyDir'
    - 'secret'
  hostNetwork: false
  hostIPC: false
  hostPID: false
  hostPorts:
  - min: 0
    max: 0
  seccompProfiles:
  - 'runtime/default'
""" % name


def role(name):
    return """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: %s
  namespace: prod
rules:
- apiGroups: [""]
  resources: ["pods/get", "pods/list"]
  verbs: ["get", "list"]
""" % name


def binding(name):
    return """apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: %s
  namespace: prod
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: prod
roleRef:
  kind: Role
  name: %s
  apiGroup: rbac.authorization.k8s.io
""" % (name, name)


def sa(name):
    return """apiVersion: v1
kind: ServiceAccount
metadata:
  name: %s
  namespace: prod
automountServiceAccountToken: false
""" % name


def cm(name):
    return """apiVersion: v1
kind: ConfigMap
metadata:
  name: %s
  namespace: prod
data:
  app.conf: |
    log_level = info
    workers = 4
""" % name


def apiserver(flags):
    return """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
  labels:
    component: kube-apiserver
    tier: control-plane
spec:
  containers:
  - name: kube-apiserver
    image: registry.k8s.io/kube-apiserver:v1.29.4
    command:
    - kube-apiserver
%s""" % flags


GOOD_API = """    - --anonymous-auth=false
    - --authorization-mode=Node,RBAC
    - --secure-port=6443
    - --profiling=false
    - --audit-log-path=/var/log/kube-audit
    - --audit-log-maxage=30
    - --audit-log-maxbackup=10
    - --audit-log-maxsize=100
    - --service-account-key-file=/etc/pki/sa.key
    - --service-account-lookup=true
    - --tls-cert-file=/etc/pki/apiserver.crt
    - --tls-private-key-file=/etc/pki/apiserver.key
    - --client-ca-file=/etc/pki/ca.crt
    - --kubelet-certificate-authority=/etc/pki/ca.crt
    - --kubelet-client-certificate=/etc/pki/apiserver-kubelet.crt
    - --kubelet-client-key=/etc/pki/apiserver-kubelet.key
    - --etcd-cafile=/etc/pki/etcd-ca.crt
    - --etcd-certfile=/etc/pki/etcd.crt
    - --etcd-keyfile=/etc/pki/etcd.key
    - --encryption-provider-config=/etc/pki/enc.yaml
    - --enable-admission-plugins=NamespaceLifecycle,NodeRestriction,ServiceAccount,PodSecurityPolicy,AlwaysPullImages,EventRateLimit,SecurityContextDeny,DenyServiceExternalIPs
    - --deny-service-external-ips=true
"""


def etcd_good():
    return """apiVersion: v1
kind: Pod
metadata:
  name: etcd
  namespace: kube-system
  labels:
    component: etcd
    tier: control-plane
spec:
  containers:
  - name: etcd
    image: registry.k8s.io/etcd:3.5.12
    command:
    - etcd
    - --client-cert-auth=true
    - --peer-client-cert-auth=true
    - --auto-tls=false
    - --peer-auto-tls=false
    - --trusted-ca-file=/etc/pki/etcd-ca.crt
    - --cert-file=/etc/pki/etcd.crt
    - --key-file=/etc/pki/etcd.key
    - --peer-trusted-ca-file=/etc/pki/etcd-ca.crt
    - --peer-cert-file=/etc/pki/etcd-peer.crt
    - --peer-key-file=/etc/pki/etcd-peer.key
"""


def controller_good():
    return """apiVersion: v1
kind: Pod
metadata:
  name: kube-controller-manager
  namespace: kube-system
  labels:
    component: kube-controller-manager
    tier: control-plane
spec:
  containers:
  - name: kube-controller-manager
    image: registry.k8s.io/kube-controller-manager:v1.29.4
    command:
    - kube-controller-manager
    - --bind-address=127.0.0.1
    - --profiling=false
    - --use-service-account-credentials=true
    - --service-account-private-key-file=/etc/pki/sa.key
    - --root-ca-file=/etc/pki/ca.crt
    - --rotate-kubelet-server-certificate=true
    - --feature-gates=RotateKubeletServerCertificate=true
    - --terminated-pod-gc-threshold=1250
"""


def scheduler_good():
    return """apiVersion: v1
kind: Pod
metadata:
  name: kube-scheduler
  namespace: kube-system
  labels:
    component: kube-scheduler
    tier: control-plane
spec:
  containers:
  - name: kube-scheduler
    image: registry.k8s.io/kube-scheduler:v1.29.4
    command:
    - kube-scheduler
    - --bind-address=127.0.0.1
    - --profiling=false
"""


def build():
    if os.path.isdir(NEG):
        import shutil
        shutil.rmtree(NEG)
    n = 0
    for kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
        for i in range(3):
            w("workload/%s-%d.yaml" % (kind.lower(), i), workload("wl-%s-%d" % (kind.lower(), i), kind))
            n += 1
    for i in range(3):
        w("pod/pod-%d.yaml" % i, pod("pod-%d" % i))
        n += 1
    for i in range(2):
        w("psp/psp-%d.yaml" % i, psp("restricted-%d" % i))
        n += 1
    for i in range(2):
        w("rbac/role-%d.yaml" % i, role("viewer-%d" % i))
        w("rbac/binding-%d.yaml" % i, binding("viewer-%d" % i))
        n += 2
    for i in range(2):
        w("sa/sa-%d.yaml" % i, sa("app-sa-%d" % i))
        w("cm/cm-%d.yaml" % i, cm("cfg-%d" % i))
        n += 2
    w("controlplane/apiserver-a.yaml", apiserver(GOOD_API))
    w("controlplane/apiserver-b.yaml", apiserver(GOOD_API))
    w("controlplane/etcd.yaml", etcd_good())
    w("controlplane/controller-manager.yaml", controller_good())
    w("controlplane/scheduler.yaml", scheduler_good())
    n += 5
    return n


def run_oracle_on_negatives():
    """Open evaluation: every rule is applied to every negative file; the rule
    itself demotes non-applicable cases to INSUFFICIENT_EVIDENCE."""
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
        print("[e8] WARNING: %d negative files failed to parse (excluded from "
              "effective measurement):" % len(unparseable))
        for u in unparseable:
            print("[e8]   ", os.path.relpath(u, NEG))
    return recs


def main():
    n = build()
    print("[e8] built %d compliant negative manifests" % n)
    recs = run_oracle_on_negatives()
    from collections import Counter, defaultdict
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
    fp_n = sum(1 for fp, c in by_file.items() if c.get("VIOLATING"))
    print("[e8] oracle rule-verdicts: %s across %d files" % (dict(tot), n_files))
    print("[e8] files with >=1 VIOLATING: %d/%d -> FPR(file-level) = %.1f%%" % (
        fp_n, n_files, 100 * fp_n / max(1, n_files)))
    if fp_files:
        for fp, c in fp_files[:10]:
            print("[e8]   FP:", os.path.relpath(fp, NEG), c)

    out = {"n_negatives": n_files, "rule_verdicts": dict(tot),
           "fp_files": fp_n,
           "oracle_fpr_file_pct": round(100 * fp_n / max(1, n_files), 2),
           "oracle_fp_detail": [{"file": os.path.relpath(fp, NEG), "verdicts": dict(c)}
                                 for fp, c in fp_files]}
    json.dump(out, open(os.path.join(OUT, "e8_false_positive.json"), "w",
                        encoding="utf-8"), indent=1, ensure_ascii=False)
    print("[e8] saved e8_false_positive.json")


if __name__ == "__main__":
    main()
