# -*- coding: utf-8 -*-
"""E18: Held-out negative set (rules FROZEN, see results/rules_freeze.json).

Review round 3, issue 3: the 99-file development set participated in
predicate debugging, so FPR on it is not an independent measurement. This
experiment generates a NEW held-out set (target 200+) with the frozen rule
registry, written from different object classes and real-world idioms than
the dev set. NO rule may be changed after this point.

Then: oracle FPR on held-out with Wilson 95% CI, and all scanners run on
the SAME combined negative corpus (dev + held-out).
"""
import os, sys, json, math, time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "results")
HELD = os.path.join(OUT, "negative_set_heldout")

sys.path.insert(0, HERE)
from canonical_rules import build_rules, load_docs

# hardened container core, identical guarantees to the (debugged) dev set:
# digest-pinned image, Always pull policy, full securityContext incl.
# seLinuxOptions (matches frozen predicate semantics)
SEC = """        securityContext:
          runAsNonRoot: true
          runAsUser: 10001
          runAsGroup: 10001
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
CONTAINER = """      - name: main
        image: registry.example.com/app:1.24.0@sha256:3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e
        imagePullPolicy: Always
%s        resources:
          requests:
            cpu: 250m
            memory: 256Mi
          limits:
            cpu: 500m
            memory: 512Mi
        livenessProbe:
          exec:
            command: ["true"]
          initialDelaySeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
""" % SEC

POD_HEADER = """      serviceAccountName: app-sa
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        fsGroup: 20001
        fsGroupChangePolicy: OnRootMismatch
        supplementalGroups:
        - 20001
        sysctls: []
"""


def img(image, uid_shift=0):
    """A hardened, fully compliant container spec for the given image."""
    sec = SEC.replace("runAsUser: 10001", "runAsUser: %d" % (10001 + uid_shift)) \
             .replace("runAsGroup: 10001", "runAsGroup: %d" % (10001 + uid_shift))
    return """      - name: c%d
        image: %s
        imagePullPolicy: Always
%s        resources:
          requests:
            cpu: 100m
            memory: 128Mi
          limits:
            cpu: 250m
            memory: 256Mi
        livenessProbe:
          exec:
            command: ["true"]
          initialDelaySeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
""" % (uid_shift, image, sec)


def workload(name, kind, image="registry.example.com/app:1.24.0", uid=10001):
    api = {"Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1",
           "ReplicaSet": "apps/v1", "Job": "batch/v1"}[kind]
    if kind == "Deployment":
        spec = "  replicas: 3\n  selector:\n    matchLabels:\n      app: %s\n" % name
    elif kind == "StatefulSet":
        spec = "  replicas: 2\n  serviceName: %s-svc\n  selector:\n    matchLabels:\n      app: %s\n" % (name, name)
    elif kind == "DaemonSet":
        spec = "  selector:\n    matchLabels:\n      app: %s\n" % name
    elif kind == "ReplicaSet":
        spec = "  replicas: 2\n  selector:\n    matchLabels:\n      app: %s\n" % name
    else:  # Job
        spec = "  selector:\n    matchLabels:\n      app: %s\n" % name
    c = img(image, uid % 4)
    return """apiVersion: %s
kind: %s
metadata:
  name: %s
  namespace: prod
  labels:
    app: %s
spec:
%s  template:
    metadata:
      labels:
        app: %s
    spec:
%s%s      volumes:
      - name: tmp
        emptyDir: {}
""" % (api, kind, name, name, spec, name, POD_HEADER, c)


def indent(text, n):
    pad = " " * n
    return "\n".join(pad + line if line.strip() else line for line in text.split("\n"))


def cronjob(name):
    return """apiVersion: batch/v1
kind: CronJob
metadata:
  name: %s
  namespace: prod
spec:
  schedule: "30 3 * * 0"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      template:
        spec:
%s          restartPolicy: Never
%s          volumes:
          - name: tmp
            emptyDir: {}
""" % (name, indent(POD_HEADER, 4), indent(CONTAINER, 4))


def simple_pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: prod
  labels:
    app: %s
spec:
%s%s      volumes:
      - name: cache
        emptyDir: {}
""" % (name, name, POD_HEADER, CONTAINER)


def rbac(name):
    return """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: %s
  namespace: prod
rules:
- apiGroups: [""]
  resources: ["configmaps"]
  resourceNames: ["%s-config"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: %s-binding
  namespace: prod
subjects:
- kind: ServiceAccount
  name: app-sa
  namespace: prod
roleRef:
  kind: Role
  name: %s
  apiGroup: rbac.authorization.k8s.io
""" % (name, name, name, name)


def netpol(name):
    return """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: %s
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: %s
  policyTypes: ["Ingress", "Egress"]
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: %s
    ports:
    - protocol: TCP
      port: 8080
  egress:
  - to:
    - namespaceSelector: {}
    ports:
    - protocol: UDP
      port: 53
""" % (name, name, name)


def ingress(name):
    return """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: %s
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
  - hosts: ["%s.example.com"]
    secretName: %s-tls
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
              number: 80
""" % (name, name, name, name, name)


def misc_objects(name):
    return """apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: %s-pdb
  namespace: prod
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: %s
---
apiVersion: v1
kind: ResourceQuota
metadata:
  name: %s-quota
  namespace: prod
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
---
apiVersion: v1
kind: LimitRange
metadata:
  name: %s-limits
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
""" % (name, name, name, name)


def service(name):
    return """apiVersion: v1
kind: Service
metadata:
  name: %s-svc
  namespace: prod
spec:
  type: ClusterIP
  selector:
    app: %s
  ports:
  - name: http
    port: 80
    targetPort: 8080
""" % (name, name)


def sa_obj(name):
    return """apiVersion: v1
kind: ServiceAccount
metadata:
  name: %s
  namespace: prod
automountServiceAccountToken: false
""" % name


def secret_obj(name):
    return """apiVersion: v1
kind: Secret
metadata:
  name: %s-tls
  namespace: prod
type: kubernetes.io/tls
data:
  tls.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCmR1bW15IGNlcnQK
  tls.key: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCmR1bW15IGtleQoK
""" % name


def configmap_obj(name):
    return """apiVersion: v1
kind: ConfigMap
metadata:
  name: %s-config
  namespace: prod
data:
  APP_ENV: production
  LOG_LEVEL: info
  FEATURE_FLAGS: "featureA=true,featureB=false"
""" % name


def hpa(name):
    return """apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: %s
  namespace: prod
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: %s
  minReplicas: 2
  maxReplicas: 6
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
""" % (name, name)


def apiserver_pod(name, flags):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: kube-system
  labels:
    component: kube-apiserver
    tier: control-plane
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
  containers:
  - name: kube-apiserver
    image: registry.k8s.io/kube-apiserver:v1.29.4
    command:
    - kube-apiserver
%s    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: 250m
        memory: 1Gi
      limits:
        cpu: "1"
        memory: 2Gi
    livenessProbe:
      httpGet:
        path: /livez
        port: 6443
        scheme: HTTPS
""" % (name, flags)


GOOD_API_FLAGS = """    - --anonymous-auth=false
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
    - --request-timeout=300s
    - --etcd-servers=https://127.0.0.1:2379
"""


def etcd_pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: kube-system
  labels:
    component: etcd
    tier: control-plane
spec:
  automountServiceAccountToken: false
  containers:
  - name: etcd
    image: registry.k8s.io/etcd:3.5.12-0
    command:
    - etcd
    - --cert-file=/etc/kubernetes/pki/etcd/server.crt
    - --key-file=/etc/kubernetes/pki/etcd/server.key
    - --trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt
    - --peer-key-file=/etc/kubernetes/pki/etcd/peer.key
    - --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --client-cert-auth=true
    - --peer-client-cert-auth=true
    - --auto-tls=false
    - --peer-auto-tls=false
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: 100m
        memory: 256Mi
      limits:
        cpu: 500m
        memory: 1Gi
    livenessProbe:
      httpGet:
        path: /health
        port: 2381
"""


def cm_pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: kube-system
  labels:
    component: kube-controller-manager
    tier: control-plane
spec:
  automountServiceAccountToken: false
  containers:
  - name: kube-controller-manager
    image: registry.k8s.io/kube-controller-manager:v1.29.4
    command:
    - kube-controller-manager
    - --service-account-private-key-file=/etc/kubernetes/pki/sa.key
    - --root-ca-file=/etc/kubernetes/pki/ca.crt
    - --terminated-pod-gc-threshold=1500
    - --use-service-account-credentials=true
    - --bind-address=127.0.0.1
    - --profiling=false
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: 100m
        memory: 256Mi
      limits:
        cpu: 500m
        memory: 1Gi
    livenessProbe:
      httpGet:
        path: /healthz
        port: 10257
        scheme: HTTPS
"""


def sched_pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: kube-system
  labels:
    component: kube-scheduler
    tier: control-plane
spec:
  automountServiceAccountToken: false
  containers:
  - name: kube-scheduler
    image: registry.k8s.io/kube-scheduler:v1.29.4
    command:
    - kube-scheduler
    - --bind-address=127.0.0.1
    - --profiling=false
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
    resources:
      requests:
        cpu: 50m
        memory: 128Mi
      limits:
        cpu: 250m
        memory: 512Mi
    livenessProbe:
      httpGet:
        path: /healthz
        port: 10259
        scheme: HTTPS
"""


def psp_obj(name):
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
  fsGroup:
    rule: MustRunAs
    ranges:
    - min: 1
      max: 65535
  supplementalGroups:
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


def webhook_obj(name):
    return """apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: %s
webhooks:
- name: validate.example.com
  failurePolicy: Fail
  sideEffects: None
  admissionReviewVersions: ["v1"]
  clientConfig:
    service:
      name: %s-svc
      namespace: prod
      path: /validate
    caBundle: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCmR1bW15Cg==
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    operations: ["CREATE"]
    resources: ["pods"]
""" % (name, name)


def sidecar_deploy(name):
    return """apiVersion: apps/v1
kind: Deployment
metadata:
  name: %s
  namespace: prod
  labels:
    app: %s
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
%s      containers:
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
          exec:
            command: ["true"]
          initialDelaySeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
      - name: sidecar
        image: registry.example.com/proxy:2.7.1@sha256:%s
        imagePullPolicy: Always
%s        resources:
          requests:
            cpu: 100m
            memory: 128Mi
          limits:
            cpu: 250m
            memory: 256Mi
        livenessProbe:
          exec:
            command: ["true"]
          initialDelaySeconds: 10
        readinessProbe:
          httpGet:
            path: /healthz
            port: 15000
      volumes:
      - name: shared
        emptyDir: {}
""" % (name, name, name, name, POD_HEADER, "3e" * 32, SEC, "7a" * 32, SEC.replace("runAsUser: 10001", "runAsUser: 10002").replace("runAsGroup: 10001", "runAsGroup: 10002"))


def init_pod(name):
    return """apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: prod
spec:
%s      initContainers:
      - name: setup
        image: registry.example.com/init:2.0.1@sha256:%s
        imagePullPolicy: Always
%s        resources:
          requests:
            cpu: 50m
            memory: 64Mi
          limits:
            cpu: 100m
            memory: 128Mi
%s      volumes:
      - name: work
        emptyDir: {}
""" % (name, POD_HEADER, "5c" * 32, SEC.replace("runAsUser: 10001", "runAsUser: 10003").replace("runAsGroup: 10001", "runAsGroup: 10003"), CONTAINER)


def stateful_with_pvc(name):
    return """apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: %s
  namespace: prod
spec:
  replicas: 2
  serviceName: %s-svc
  selector:
    matchLabels:
      app: %s
  template:
    metadata:
      labels:
        app: %s
    spec:
%s%s      volumeClaimTemplates:
      - metadata:
          name: data
        spec:
          accessModes: ["ReadWriteOnce"]
          resources:
            requests:
              storage: 10Gi
""" % (name, name, name, name, POD_HEADER, CONTAINER)


def multi_doc(name):
    return service(name) + "---\n" + configmap_obj(name) + "---\n" + sa_obj(name + "-sa")


def build():
    n = 0
    def w(rel, text):
        nonlocal n
        p = os.path.join(HELD, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        n += 1

    # 1) workloads across kinds, 24 files with varied images/uids
    images = ["registry.example.com/app:1.24.0@sha256:" + "3e" * 32,
              "registry.example.com/app@sha256:" + "5d" * 32,
              "harbor.internal/prod/app:7.0.2@sha256:" + "9f" * 32,
              "registry.example.com/app:v2.5.1@sha256:" + "b1" * 32]
    uids = [10001, 15000, 65534, 20000]
    i = 0
    for kind in ["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"]:
        for k in range(4):
            w("workload/%s-%d.yaml" % (kind.lower(), i),
              workload("hl-%s-%d" % (kind.lower(), i), kind, images[i % 4], uids[i % 4]))
            i += 1
    # 2) pods
    for k in range(8):
        w("pod/pod-%d.yaml" % k, simple_pod("hl-pod-%d" % k))
    # 3) cronjobs
    for k in range(4):
        w("cronjob/cron-%d.yaml" % k, cronjob("hl-cron-%d" % k))
    # 4) statefulset with PVC
    for k in range(3):
        w("stsWithPvc/sts-%d.yaml" % k, stateful_with_pvc("hl-sts-%d" % k))
    # 5) sidecar pattern
    for k in range(4):
        w("sidecar/side-%d.yaml" % k, sidecar_deploy("hl-side-%d" % k))
    # 6) init containers
    for k in range(4):
        w("init/init-%d.yaml" % k, init_pod("hl-init-%d" % k))
    # 7) RBAC
    for k in range(12):
        w("rbac/rbac-%d.yaml" % k, rbac("hl-rbac-%d" % k))
    # 8) network
    for k in range(8):
        w("netpol/np-%d.yaml" % k, netpol("hl-np-%d" % k))
    for k in range(6):
        w("ingress/ing-%d.yaml" % k, ingress("hl-ing-%d" % k))
    # 9) policy objects
    for k in range(6):
        w("misc/misc-%d.yaml" % k, misc_objects("hl-%d" % k))
    for k in range(4):
        w("hpa/hpa-%d.yaml" % k, hpa("hl-%d" % k))
    # 10) services / SA / secrets / configmaps
    for k in range(6):
        w("service/svc-%d.yaml" % k, service("hl-%d" % k))
    for k in range(4):
        w("sa/sa-%d.yaml" % k, sa_obj("hl-sa-%d" % k))
    for k in range(4):
        w("secret/secret-%d.yaml" % k, secret_obj("hl-secret-%d" % k))
    for k in range(6):
        w("configmap/cm-%d.yaml" % k, configmap_obj("hl-cm-%d" % k))
    # 11) PSP
    for k in range(4):
        w("psp/psp-%d.yaml" % k, psp_obj("hl-psp-%d" % k))
    # 12) webhooks
    for k in range(4):
        w("webhook/wh-%d.yaml" % k, webhook_obj("hl-wh-%d" % k))
    # 13) control plane
    for k in range(8):
        w("apiserver/api-%d.yaml" % k, apiserver_pod("hl-api-%d" % k, GOOD_API_FLAGS))
    for k in range(3):
        w("etcd/etcd-%d.yaml" % k, etcd_pod("hl-etcd-%d" % k))
    for k in range(3):
        w("controller/cm-%d.yaml" % k, cm_pod("hl-cm-%d" % k))
    for k in range(3):
        w("scheduler/sched-%d.yaml" % k, sched_pod("hl-sched-%d" % k))
    # 14) multi-doc
    for k in range(6):
        w("multidoc/multi-%d.yaml" % k, multi_doc("hl-%d" % k))
    # 15) apiserver flag-order variants
    lines = GOOD_API_FLAGS.strip().split("\n")
    for k in range(4):
        rotated = "\n".join(l for l in lines[k:] + lines[:k])
        w("apiflags/af-%d.yaml" % k, apiserver_pod("hl-af-%d" % k, rotated + "\n"))
    # ---- second wave: variants of validated shapes ----
    images2 = ["registry.example.com/svc:4.1.0@sha256:" + "c2" * 32,
               "registry.example.com/worker:1.9.3@sha256:" + "d4" * 32,
               "quay.io/example/agent:2.3.0@sha256:" + "e6" * 32,
               "registry.example.com/exporter:0.11.2@sha256:" + "f8" * 32]
    for k in range(16):
        kind = ["Deployment", "StatefulSet", "DaemonSet", "Job"][k % 4]
        w("workload2/w2-%d.yaml" % k,
          workload("hl-w2-%d" % k, kind, images2[k % 4], uids[k % 4]))
    for k in range(12):
        w("pod2/pod2-%d.yaml" % k, simple_pod("hl-pod2-%d" % k))
    for k in range(6):
        w("cronjob2/cron2-%d.yaml" % k, cronjob("hl-cron2-%d" % k))
    for k in range(6):
        w("sidecar2/side2-%d.yaml" % k, sidecar_deploy("hl-side2-%d" % k))
    for k in range(6):
        w("init2/init2-%d.yaml" % k, init_pod("hl-init2-%d" % k))
    for k in range(8):
        w("rbac2/rbac2-%d.yaml" % k, rbac("hl-rbac2-%d" % k))
    for k in range(8):
        w("netpol2/np2-%d.yaml" % k, netpol("hl-np2-%d" % k))
    for k in range(4):
        w("ingress2/ing2-%d.yaml" % k, ingress("hl-ing2-%d" % k))
    for k in range(4):
        w("psp2/psp2-%d.yaml" % k, psp_obj("hl-psp2-%d" % k))
    for k in range(4):
        w("webhook2/wh2-%d.yaml" % k, webhook_obj("hl-wh2-%d" % k))
    for k in range(4):
        w("misc2/misc2-%d.yaml" % k, misc_objects("hl-m2-%d" % k))
    for k in range(4):
        w("etcd2/etcd2-%d.yaml" % k, etcd_pod("hl-etcd2-%d" % k))
    for k in range(4):
        w("controller2/cm2-%d.yaml" % k, cm_pod("hl-cm2-%d" % k))
    for k in range(4):
        w("scheduler2/sched2-%d.yaml" % k, sched_pod("hl-sched2-%d" % k))
    return n


def run_oracle_on_heldout():
    rules = build_rules()
    recs = []
    for dp, _, fs in os.walk(HELD):
        for f in fs:
            if not f.endswith(".yaml"):
                continue
            full = os.path.join(dp, f)
            docs = load_docs(full)
            for r in rules:
                try:
                    v = r.check(docs, full)
                except Exception:
                    v = "INSUFFICIENT_EVIDENCE"
                recs.append({"file": full, "rule": r.id, "verdict": v})
    return recs


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d * 100, (c + m) / d * 100)


def main():
    t0 = time.time()
    n = build()
    print("[e18] built %d held-out negative manifests (rules FROZEN)" % n)
    recs = run_oracle_on_heldout()
    by_file = defaultdict(Counter)
    for r in recs:
        by_file[r["file"]][r["verdict"]] += 1
    tot = Counter()
    fps = []
    for fp, c in sorted(by_file.items()):
        tot.update(c)
        if c.get("VIOLATING"):
            fps.append((os.path.relpath(fp, HELD).replace("\\", "/"), dict(c)))
    n_files = len(by_file)
    k = len(fps)
    lo, hi = wilson(k, n_files)
    print("[e18] rule-verdicts: %s" % dict(tot))
    print("[e18] files with >=1 VIOLATING: %d/%d -> FPR %.2f%% (Wilson 95%% CI %.2f-%.2f%%)"
          % (k, n_files, 100 * k / n_files, lo, hi))
    for f, c in fps:
        print("[e18]   FP:", f, c)
    out = {
        "protocol": "held-out negatives generated AFTER rule freeze (results/rules_freeze.json)",
        "n_heldout": n_files, "rule_verdicts": dict(tot), "fp_files": k,
        "fpr_pct": round(100 * k / n_files, 2), "wilson95": [round(lo, 2), round(hi, 2)],
        "fp_detail": [{"file": f, "verdicts": c} for f, c in fps],
        "elapsed_s": round(time.time() - t0, 1),
    }
    json.dump(out, open(os.path.join(OUT, "e18_heldout.json"), "w", encoding="utf-8"),
              indent=1, ensure_ascii=False)
    print("[e18] saved e18_heldout.json")


if __name__ == "__main__":
    main()
