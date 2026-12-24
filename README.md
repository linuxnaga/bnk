# bnk-qkview

A command-line troubleshooter for [F5 BIG-IP Next for Kubernetes](https://clouddocs.f5.com/bigip-next-for-kubernetes/latest/).
It reads a qkview that you have already extracted, and reports what looks wrong, the evidence for it, and what to do next.
It works offline and never contacts a cluster.

## Use it

It needs Python 3.9 or later.

```sh
pip install .

mkdir qk && tar -xzf my-qkview.tar.gz -C qk
bnk-qkview analyze qk
```

| Command | What it does |
|---|---|
| `bnk-qkview analyze DIR` | Runs every check. `-f markdown` or `-f json` changes the format, `-o FILE` saves it. |
| `bnk-qkview timeline DIR` | Lists events, restarts, state changes, configuration changes and log errors in time order. |
| `bnk-qkview inventory DIR` | Shows how each file in the qkview was understood. |
| `bnk-qkview checks` | Lists every check and log signature. |

`analyze` exits with 1 when it has a critical finding, so it can be used in scripts. Change that with `--fail-on`.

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
- **Licensing:** the License resource and the CWC status
- **F5 resources:** status conditions, VLAN self IPs and MTU, egress SNAT pools
- **Gateway API:** status conditions, and routes that point at missing gateways, services or endpoints
- **Logs:** known error messages from TMM, CWC, the CNE controller, multus and coremond

A check with no data to work on is listed as **skipped**, never as passed.

## Know its limits

**It has not been run on a real qkview yet.** F5 does not publish the layout of the files inside a BNK qkview, so:

- The tool recognises files by their content and not by their path. It accepts JSON, YAML, `kubectl get pods` tables, logs, `.gz` files and archives inside the folder.
- The bundles in `tests/` are made up.
- When you first run it on a real qkview, start with `inventory` to see whether anything important was not recognised.

What the checks are based on:

| Source | Used for |
|---|---|
| F5 troubleshooting and install guides | Most checks, and their advice |
| F5 CWC log message list (CNF edition) | License and RabbitMQ messages |
| F5 Service Proxy (SPK) resource references | VLAN and egress rules. BNK uses the same resources, but the rules could differ. |
| F5's [bnk-forge](https://github.com/f5devcentral/bnk-forge) source | Shape of the CWC license status, the `LicenseActive` condition, and the "waiting for License CR" message |
| General Kubernetes behaviour, and judgement about BNK | Cause links |
| General Kubernetes behaviour | Pod, node, event and Gateway API checks |

Some qkviews leave Kubernetes objects out unless they are asked for when the qkview is created. Most checks need them.

## Privacy

Qkviews can hold secrets and customer data. Do not commit one to this repository.
Reports hide license keys, bearer tokens and passwords that they recognise, but read a report before you share it.

## Develop

```sh
pip install -e '.[test]'
pytest
```

Add a log signature in `bnk_qkview/logrules.py`, and a cause in `bnk_qkview/causes.py`. Add a check in `bnk_qkview/checks/` with the `@check` decorator.
