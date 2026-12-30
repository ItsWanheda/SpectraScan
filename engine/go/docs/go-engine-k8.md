# K8 — Segmentation Intelligence

K8 derives deterministic segmentation intelligence from the versioned discovery report.

It maps discovered targets to the most-specific matching requested IP prefix and local scanner-interface prefix. It reports IPv4/IPv6 groups, host membership, responsive host counts, confirmed TCP port/service counts, and nested/overlapping prefix relationships. A direct ARP reply tied to the matching local interface can elevate that specific membership to observed Layer-2 neighbor evidence; a neighbor-cache entry alone cannot.

These are **IP-prefix segmentation groups**, not verified VLANs, L2 broadcast domains, gateway paths, firewall ACLs, or isolation boundaries. Host membership is classified as inferred. The engine does not claim that co-membership proves host-to-host connectivity, nor that different prefixes are isolated.

Run:

```sh
go run ./cmd/spectrascan-engine segmentation --input ./reports/discovery.json --output ./reports/segmentation.json
```

The report is deterministic for the same discovery input and contains explicit limitations so downstream Python correlation and the 3D workbench can preserve the distinction between observed scope/interface facts and inferred host membership.
