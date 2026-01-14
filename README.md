# Rule-based-Labeling-with-Zeek
Rule-based framework for consistent, MITRE ATT&amp;CK and CAPEC-aligned relabeling of IoT intrusion datasets using Zeek logs to enable cross-dataset interoperability.
This is a lightweight, reproducible framework designed to enable **consistent and interpretable relabeling of IoT intrusion datasets**.  
It aims to move beyond model-centric evaluation and toward **dataset interoperability**, allowing researchers to merge, compare, and extend network intrusion datasets while preserving semantic and behavioral coherence.

This project accompanies the paper *[A Rule-Based Label Harmonization Framework for Cross-Dataset IoT Intrusion Detection]* and demonstrates how **Zeek-based rule-driven labeling**, guided by **MITRE ATT&CK** and **CAPEC** taxonomies, can unify heterogeneous data sources under a shared labeling scheme.  

---

## 🚀 Objectives

- **Consistency:** Apply a shared Zeek rulebase to relabel raw traffic in a behaviorally grounded and reproducible way.  
- **Interoperability:** Enable merging of multiple IoT datasets into semantically coherent training corpora.  
- **Explainability:** Support mapping of observed network behaviors to standardized frameworks (MITRE ATT&CK / CAPEC).  
- **Transparency:** Provide open, inspectable rule files and labeling scripts to facilitate validation and reuse.  

---

## 📁 Repository Structure

**Rule-based-Labeling-with-Zeek/** 
- **rules/**
  - **zeek_labeling_script.zeek** — *Zeek script for applying labeling rules to traffic*  
  - **rules.txt** — *Rules created and used in the proof of concept described in the paper*  
  - **README.md** — *Documentation on rule logic and configuration*  
- **LICENSE**  
- **README.md**  


## Usage Overview

1. **Configure Zeek to load the labeling script automatically**  
   Modify `zeek_labeling_script.zeek` thus it points the path where you store the rules.txt file.  
   Add the `zeek_labeling_script.zeek` file to your Zeek configuration so that it runs whenever Zeek is executed.  
   This setup ensures that a dedicated log file (`conn_labeled.log`) is generated alongside other standard Zeek logs.

   Example snippet for `local.zeek`:
   ```zeek
   @load ./rules/zeek_labeling_script.zeek

3. **Generate labeled logs**  
   The labeled conn_labeled.log output will appear alongside other standard Zeek logs.

4. **Adapt rules**
   Modify or extend the example_rules.zeek file to define new behaviors or attack signatures.

5. **Integrate outputs**
   Combine labeled logs from different datasets to train or evaluate ML models using consistent, traceable labels.


## 📖 Citation

If you use this framework or part of its methodology, please cite the corresponding paper:

[A Rule-Based Label Harmonization Framework for Cross-Dataset IoT Intrusion Detection]


## 📜 License

- MIT License

See the LICENSE file for details.
