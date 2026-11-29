# 🛡️ IronGate

IronGate is a DevSecOps/Cybersecurity project that follows a small payment application called **PayNest** from a code change to a running Kubernetes deployment. It answers two questions: **How can we verify that the application being deployed is the exact version that passed our checks? And how can we detect suspicious activity once it starts running?**

PayNest is a Python API that returns a fictional payment and a health status. IronGate is the system around it that tests the code, scans and signs the release, controls what can run in Kubernetes, and monitors the running application.

## How IronGate works

| Stage | What happens |
| --- | --- |
| **1. Check the code** | Each pull request runs application tests and security checks. These look for exposed secrets, risky code, vulnerable dependency changes, and unsafe infrastructure settings. |
| **2. Build and scan the image** | After a change reaches `main`, GitHub Actions packages PayNest into a Docker image and pushes it to GitHub Container Registry (GHCR). Trivy scans that exact image. A HIGH or CRITICAL finding stops the release before signing. |
| **3. Sign the release** | Cosign digitally signs the image. The pipeline also signs two records: a software bill of materials listing the packages inside the image, and a build record showing where the image came from. |
| **4. Verify before deployment** | Kubernetes checks the approved image repository and the image’s SHA-256 digest, a fingerprint that identifies the exact release. Kyverno verifies the signature and both signed records before allowing the workload to run. |
| **5. Monitor and respond** | Falco watches for suspicious activity in running containers. When an alert needs investigation, a PowerShell script helps an operator isolate the affected pod and preserve evidence. |

## 🤝 Team contributions

| Contributor | Contribution |
| --- | --- |
| **Pooja — CI/CD and software supply-chain security** | Built the GitHub Actions workflows for testing, secret scanning, source-code scanning, dependency review, and infrastructure policy checks. Configured pull-request protections, investigated a container image blocked by Trivy, and updated the image so it passed the scan. Automated publishing to GHCR, SBOM generation, build provenance, and keyless signing with Cosign. Recorded the image digest and signer for independent verification. |
| **Ajitha — Kubernetes security and runtime defense** | Verified the image signature, provenance, and SBOM, then deployed PayNest by digest and confirmed its health. Configured Kubernetes admission controls and network policies, developed six Falco detection rules, and automated admission tests and event replay in CI. Tested manual workload isolation, ran cluster configuration checks, and recorded detection and containment results. |

## What the project demonstrated

- **A security scan stopped a release.** Trivy found vulnerabilities in a candidate image and the signing stage did not run. After the base image was updated and unnecessary packaging tools were removed, the rebuilt image passed the scan and was signed.
- **Pull-request checks ran before merge.** Six checks passed on the change that introduced Kubernetes and Terraform policy tests. The change was reviewed and approved before it reached `main`.
- **Kubernetes enforced the release rules.** The signed-image admission test accepted the approved release by digest. It rejected an image referenced only by a tag and a separate image that had a digest but lacked a trusted signature.
- **The deployed application responded.** Both the PayNest pod and the verification pod showed `1/1 Running`. A request from a separate pod reached the PayNest service and returned `{"status":"ok"}`.
- **Runtime monitoring detected suspicious activity.** The lab recorded alerts for shell access, attempts to contact the instance metadata service, and behavior associated with cryptomining or container escape.

### Results from the lab

| Measurement | Recorded result |
| --- | --- |
| Verified release | One deployed image had a verified signature, signed build provenance, and a signed SPDX inventory listing 31 packages. |
| Blocked deployments | Three deployment attempts were denied in the recorded live tests. |
| Detection coverage | Four of five test scenarios generated runtime alerts. Kubernetes blocked the fifth scenario before its container could start. |
| Detection time | Alerts appeared within roughly one second in the recorded scenarios. Scenario start times were recorded to one-second precision. |
| Containment time | About 38 seconds from alert to pod deletion in one manually triggered run. |

The demonstrated release used **GHCR and a local Kubernetes cluster**. The repository also includes Terraform configuration for AWS ECR and draft Falco Talon rules for automated response. The measured containment result came from the manual PowerShell procedure.

## Technologies used

| Area | Technologies | Purpose |
| --- | --- | --- |
| Application | Python, SQLite, `unittest` | Serve fictional payment data and test application behavior. |
| CI/CD | GitHub Actions, GitHub pull requests and rulesets | Automate checks, require review, and control releases. |
| Code and dependency security | Gitleaks, Semgrep, GitHub Dependency Review | Detect exposed secrets, risky code patterns, and vulnerable dependency changes. |
| Infrastructure checks | Terraform, Checkov, Conftest, Open Policy Agent (Rego) | Validate infrastructure configuration and test security rules against allowed and denied examples. |
| Container build and scanning | Docker Buildx, GHCR, Trivy | Build, store, and scan the PayNest image. |
| Release verification | Syft, SPDX, SLSA provenance, Cosign | Record the image contents and build origin, then sign and verify the release. |
| Kubernetes security | Kubernetes, kind, Helm, Kyverno, Pod Security, NetworkPolicy | Run a local cluster, verify incoming workloads, restrict privileges, and control network traffic. |
| Runtime monitoring and response | Falco with eBPF, Kubernetes audit logs, PowerShell | Detect suspicious behavior, replay recorded events, and contain affected workloads. |
| Security posture and reporting | Kubescape, Grafana | Scan Kubernetes configurations and provide a dashboard definition for security metrics. |

## Run PayNest locally

To try the application on Windows, open PowerShell in the repository root and run:

```powershell
py -3 app/paynest.py
