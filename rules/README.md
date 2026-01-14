# Zeek Rule-Based Labeling Framework

This directory contains the **rule specification and documentation** for the rule-based labeling framework used in the **proof of concept described in the paper**. The rules defined here are **created by the authors and actively used** by the accompanying Zeek labeling script to assign semantic labels to network flows.

The framework operates at the **flow level**, leveraging Zeek connection logs rather than individual packets. Each network flow is evaluated against a user-defined rule set, and matching flows are assigned labels aligned with established attack taxonomies.

---

## Overview

The labeling process is driven by an external rule configuration file (e.g., `rules.txt`). Each rule specifies a set of conditions over connection-level attributes (protocol, service, IPs, ports, flow direction, and behavioral constraints). When a flow satisfies all conditions of a rule, the corresponding label is assigned.

Flows that do not match any rule are considered **benign by default**, excluding local broadcast traffic or other protocols explicitly filtered by the framework.

The rule syntax is inspired by **Suricata-style rules**, but adapted to operate on **aggregated Zeek flow records**, enabling expressive and semantically meaningful labeling at the dataset level.

---

## Rule File Overview

Each rule is defined on a **single line**, with fields separated by whitespace. The general structure is:

```
ID Label Protocol Service IP.src Port.src Direction IP.dst Port.dst [msg]
```

---

## Field Descriptions

* **ID**
  Unique identifier for the rule.

* **Label**
  Label assigned if the rule matches. In this framework, labels are expressed using **MITRE ATT&CK technique identifiers** and **CAPEC attack patterns** (e.g., `T1499,CAPEC-125`).

* **Protocol**
  Transport-layer protocol: `tcp`, `udp`, `icmp`, or `any`.

* **Service**
  Application-layer service inferred by Zeek (e.g., `dns`, `quic`, `none`).

* **IP.src / IP.dst**
  Source and destination IP addresses. The keyword `any` may be used.

* **Port.src / Port.dst**
  Source and destination ports, or `any`.

* **Direction**
  Direction of communication:

  * `->` source to destination
  * `<-` reverse direction
    Bidirectional matching is intentionally not supported to preserve semantic clarity.

* **msg (optional)**
  A semicolon-separated list of **behavioral constraints** applied to the flow. The following options are supported:

  #### Packet and byte count constraints
  
  * `no_bytes`, `no_pkts`: total bytes or packets exchanged must be zero
  * `no_orig_bytes`, `no_resp_bytes`: originator or responder payload bytes must be zero
  * `no_orig_pkts`, `no_resp_pkts`: originator or responder packets must be zero

  #### Connection state constraints
  
  * `state:<value>`: Zeek connection state must match the specified value (e.g., `OTH`)
  * `history:<value>`: Zeek connection history must match the specified value (e.g., `ShR`)
  
  #### Duration constraints
  
  * `min_duration:<value>` / `max_duration:<value>`: lower and upper bounds on flow duration
  
  #### Payload byte constraints
  
  * `min_orig_bytes:<value>` / `max_orig_bytes:<value>`: originator payload byte limits
  * `min_resp_bytes:<value>` / `max_resp_bytes:<value>`: responder payload byte limits
  
  #### Packet count constraints
  
  * `min_orig_pkts:<value>` / `max_orig_pkts:<value>`: originator packet count limits
  * `min_resp_pkts:<value>` / `max_resp_pkts:<value>`: responder packet count limits
  
  #### IP-level byte constraints
  
  * `min_orig_ip_bytes:<value>` / `max_orig_ip_bytes:<value>`: originator IP-level byte limits
  * `min_resp_ip_bytes:<value>` / `max_resp_ip_bytes:<value>`: responder IP-level byte limits
  

Rules should avoid referencing dataset-specific IP addresses or ports whenever possible in order to preserve **cross-dataset generality**.

---

## Example Rule

```
icmp-flood T1499,CAPEC-125 icmp any any any -> any any no_bytes;state:OTH;min_orig_pkts:50000;no_resp_pkts;
```

This rule labels a flow as **Denial of Service (T1499, CAPEC-125)** if:

* The protocol is ICMP
* No bytes are exchanged
* The connection state is `OTH`
* The originator sends at least 50000 packets
* The responder sends no packets

---

## Formal Rule Grammar (EBNF)

For completeness and to eliminate ambiguity, the rule syntax is formally specified below using an **EBNF-style grammar**. This grammar defines the exact structure accepted by the labeling script and complements the informal description provided above.

```ebnf
(* One rule per line. Fields are whitespace-separated *)

rule = rule_id, WS, labels, WS, protocol, WS, service, WS,
       ip, WS, port, WS, direction, WS, ip, WS, port,
       [ WS, msg_options ] ;

rule_id = token ;

labels = mitre, ",", capec ;

mitre = "T", digit, digit, digit, digit, [ ".", digit, digit, digit ] ;

capec = "CAPEC-", digit, { digit } ;

protocol = "tcp" | "udp" | "icmp" | "any" ;

service = token | "any" ;

direction = "->" | "<-" ;

ip = "any" | ipv4 ;

ipv4 = dec_octet, ".", dec_octet, ".", dec_octet, ".", dec_octet ;

dec_octet =
    digit
  | digit, digit
  | "1", digit, digit
  | "2", ("0"|"1"|"2"|"3"|"4"), digit
  | "25", ("0"|"1"|"2"|"3"|"4"|"5") ;

port = "any" | integer ;

msg_options = option, { ";", option }, [ ";" ] ;

option =
    "no_bytes"
  | "no_pkts"
  | "no_orig_bytes" | "no_resp_bytes"
  | "no_orig_pkts" | "no_resp_pkts"
  | "state:", token
  | "history:", token
  | bound_opt, ":", number ;

bound_opt =
    "min_duration" | "max_duration"
  | "min_orig_bytes" | "max_orig_bytes"
  | "min_resp_bytes" | "max_resp_bytes"
  | "min_orig_pkts" | "max_orig_pkts"
  | "min_resp_pkts" | "max_resp_pkts"
  | "min_orig_ip_bytes" | "max_orig_ip_bytes"
  | "min_resp_ip_bytes" | "max_resp_ip_bytes" ;

number = integer | float ;

integer = digit, { digit } ;

float = digit, { digit }, ".", digit, { digit } ;

token = token_char, { token_char } ;

token_char = letter | digit | "_" | "-" | "." ;

letter = "A".."Z" | "a".."z" ;

digit = "0".."9" ;

WS = " ", { " " } ;
```

---

## Labeling Taxonomy

For semantic consistency, the framework encourages aligning flow labels with established and widely adopted attack taxonomies:

* **MITRE ATT&CK (Enterprise)**
  [https://attack.mitre.org/techniques/enterprise/](https://attack.mitre.org/techniques/enterprise/)

* **CAPEC (Common Attack Pattern Enumeration and Classification)**
  [https://capec.mitre.org/data/index.html](https://capec.mitre.org/data/index.html)

Using these taxonomies ensures that labels reflect not only observable network behavior, but also map to a shared understanding of attacker tactics and patterns. This alignment improves **interpretability**, **cross-dataset interoperability**, and **comparability with prior work**.
