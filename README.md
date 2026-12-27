# bnk-qkview

A command-line troubleshooter for [F5 BIG-IP Next for Kubernetes](https://clouddocs.f5.com/bigip-next-for-kubernetes/latest/).
It reads a qkview, and reports what looks wrong, the evidence for it, and what to do next.
It works offline and never contacts a cluster.

## Use it

It needs Python 3.9 or later.

```sh
pip install .

bnk-qkview analyze my-qkview.tar.gz
```

The archive is read in place, and nothing is written to disk. A folder that you extracted the qkview into works too.

| Command | What it does |
|---|---|
| `bnk-qkview analyze QKVIEW` | Runs every check. `-f html`, `-f markdown` or `-f json` changes the format, `-o FILE` saves it. |
| `bnk-qkview timeline QKVIEW` | Lists events, restarts, state changes, configuration changes and log errors in time order. |
| `bnk-qkview inventory QKVIEW` | Shows how each file in the qkview was understood. |
| `bnk-qkview checks` | Lists every check and log signature. |

`analyze` exits with 1 when it has a critical finding, so it can be used in scripts. Change that with `--fail-on`.

### Share a report

```sh
bnk-qkview analyze my-qkview.tar.gz -f html -o report.html --redact-key key.json
```

This makes one HTML file to attach to a support case. Names, IP and MAC addresses, host names, email addresses and ids
are replaced by labels such as `node-1`, and the same value always gets the same label. `key.json` says what each label
stands for, so keep it to yourself. BNK's own names stay, because F5 Support needs them.

Redaction is on for HTML and off for the other formats. Change that with `--redact` or `--no-redact`.
**Read the report before you send it:** a customer name that appears only inside a log line can remain.

### Deployment mode

The report starts with how BNK is deployed: on hosts or on DPUs, TMM as a daemon-set or a deployment, installed with the
lifecycle operator (FLO) or Helm, and the licensing mode. The checks and advice follow it. For example, DPU nodes must
offer scalable functions, and the TMM node label differs. The mode comes from the CNEInstance, or else from the nodes and pods.
If the tool cannot tell, or gets it wrong, set it with `--mode host` or `--mode dpu`.

### Versions and known issues

The BNK release comes from the CNEInstance. If the qkview does not hold one, give it with `--release 2.4.3`.
The tool then checks the Kubernetes or OpenShift version, newer patches with security fixes, and known issues whose
symptoms appear in the qkview. To compare every image with the release, add F5's release manifest:

```sh
bnk-qkview analyze my-qkview.tar.gz --manifest bigip-k8s-manifest-2.4.3.yaml
```

F5's release data is copied by hand into `bnk_qkview/releases.py` and `bnk_qkview/knownissues.py`, last on 2026-12-24.
It covers a few releases and ten known issues, so no match does not mean that no known issue applies.

### Causes

`analyze` groups findings under the one that probably caused them, so a broken certificate issuer is shown once, with
the certificates and pods it holds up listed below it. Each link says how sure it is:

- **direct:** the data ties the two together, for example the pod mounts that certificate's Secret.
- **likely:** the two usually go together in BNK, but nothing in the qkview proves it here.

When more than one cause fits, the others are shown too. `-v` shows linked findings in full, and `--flat` turns
linking off.

### Timeline

`timeline` helps to see what broke first. Narrow it with `--since`, `--until` and `--problems`.
Kubernetes keeps events for about an hour and only the last restart of each container, so the start of an older problem
can be missing. Log times without a time zone are read as UTC.

## What it checks

- **Pods and workloads:** crash loops, image pulls, out-of-memory kills, scheduling, readiness, restarts, missing components, warning events, core dumps
- **Nodes and storage:** node health, TMM labels, hugepages, SR-IOV devices, volume claims, storage class
- **Certificates:** cert-manager certificates and issuers, webhook CA bundles
- **Licensing:** the License resource, its mode, and the CWC status
- **Deployment mode:** CNEInstance settings that do not fit together, features that are configured but turned off, maintenance and demo mode, TMM on the wrong node of a DPU install, network attachments
- **F5 resources:** status conditions, VLAN self IPs and MTU
- **Routing:** BGP (GlobalRoutingConfig and RoutingConfig), VRFs, VXLANs, static routes
- **Egress:** SNAT pools, F5SPKEgress settings, EgressGateway
- **Firewall and policies:** firewall rules and their lists, policies that nothing uses, SecPolicy and NetPolicy targets, log profiles
- **Infra and GatewaySettings:** names that do not match, and settings that F5 does not allow
- **Gateway API:** status conditions, and routes that point at missing gateways, services or endpoints
- **Versions:** mixed images and releases, supported platforms, missing security patches, known issues
- **Logs:** known error messages from TMM, CWC, the CNE controller, multus and coremond

A check with no data to work on is listed as **skipped**, never as passed.

## Know its limits

**It has not been run on a real qkview yet.** F5 does not publish the layout of the files inside a BNK qkview, so:

- The tool recognises files by their content and not by their path. It accepts JSON, YAML, `kubectl get pods` tables, logs, `.gz` files and archives inside the folder.
- The bundles in `tests/` are made up.
- BGP is checked from its configuration only. The live state of BGP sessions, routes and firewall counters is not read.
- A name that cannot be found is critical only if the qkview holds others of that kind in the same namespace. Otherwise it is a warning, because the object may not have been collected.
- When you first run it on a real qkview, start with `inventory` to see whether anything important was not recognised.

What the checks are based on:

| Source | Used for |
|---|---|
| F5 troubleshooting and install guides | Most checks, and their advice |
| F5 BNK API reference (latest, read on 2026-12-27) | Deployment mode, routing, egress, firewall, policy, Infra and GatewaySettings checks |
| F5 CWC log message list (CNF edition) | License and RabbitMQ messages |
| F5's [bnk-forge](https://github.com/f5devcentral/bnk-forge) source | Shape of the CWC license status, the `LicenseActive` condition, and the "waiting for License CR" message |
| F5 release notes for 2.2.4, 2.3.4 and 2.4.0 to 2.4.3 | Supported platforms, patches and known issues |
| General Kubernetes behaviour, and judgement about BNK | Cause links |
| General Kubernetes behaviour | Pod, node, event and Gateway API checks |

Some qkviews leave Kubernetes objects out unless they are asked for when the qkview is created. Most checks need them.

## Privacy

Qkviews can hold secrets and customer data. Do not commit one to this repository.
Every report hides license keys, bearer tokens and passwords that it recognises. Names and addresses are only hidden
when redaction is on.

## Develop

```sh
pip install -e '.[test]'
pytest
```

Add a log signature in `bnk_qkview/logrules.py`, and a cause in `bnk_qkview/causes.py`. Add a check in `bnk_qkview/checks/` with the `@check` decorator.
GitHub runs the tests on every pull request.
