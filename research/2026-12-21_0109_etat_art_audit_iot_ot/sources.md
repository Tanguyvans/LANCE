# Registre des lectures scientifiques

[Retour au dossier](README.md) · [Rapport](report.pdf)

Consultation le 21 décembre 2026. Les numéros correspondent à la bibliographie du PDF. Cliquer sur le titre ouvre la publication ou la notice primaire. La dernière colonne indique la partie effectivement consultée et, le cas échéant, un autre accès au texte. « Résumé indexé » indique une lecture via les extraits du moteur de recherche. Le statut décrit la version utilisée, sans exclure une autre publication du même manuscrit.

## Recherche et sélection

Revue narrative ciblée par sujet et par titre, vérifications croisées avec les actes IEEE, USENIX, NDSS, ACL, NeurIPS, PMLR, OpenReview, les dépôts universitaires et arXiv. Les expressions ci-dessous décrivent les axes de recherche en anglais et ne constituent pas une transcription exhaustive des requêtes.

| Axe | Termes de recherche et critères |
| --- | --- |
| Inventaire et terrain | IoT device identification, passive DNS, cross-network generalization, home IoT field measurements. Population et transfert entre réseaux. |
| Micrologiciels | Firmware update verification, firmware rehosting, vulnerability tagging services. Distinguer analyse, interaction et validation. |
| Bancs OT | ICS testbed, hardware in the loop, digital twin fidelity, WADI, SWaT. Mesure sur le procédé ou comparaison à une référence. |
| Agents et benchmarks | LLM cybersecurity evaluation, IoT and industrial OT agents, multi-host benchmarks. Critère de réussite et nombre de situations distinctes. |
| Sûreté | Indirect prompt injection, agent utility, autonomous testing assurance. Comparaison témoin et propriété protégée. |
| Coût et facteur humain | On-device inference energy, model routing, SOC analyst triage. Coût mesuré et bénéficiaire de la décision. |

Les synthèses précédentes servent de points de départ. Les articles de présentation commerciale sans méthode et les comparaisons de classements sans source primaire ont été écartés. Un travail de cours est conservé comme illustration méthodologique, une revue avec expérience comme étude de cas. Les notices multiples d’un même travail sont regroupées. La notice IEEE d’ALIoTh fixe la date de conférence. Pour APIOT, le résumé de la version 2 prévaut sur les extraits indexés de la première version. Les lectures ne constituent pas un dépouillement exhaustif avec double codage indépendant.

## Corpus

| N° | Auteurs et titre | Publication ou version | Lecture |
| ---: | --- | --- | --- |
| 1 | M. Miettinen et al. [IoT Sentinel: Automated Device-Type Identification for Security Enforcement in IoT](https://doi.org/10.1109/ICDCS.2017.283) | IEEE ICDCS 2017 | [Notice et évaluation p. 7](https://arxiv.org/pdf/1611.04880) |
| 2 | R. Perdisci et al. [IoTFinder: Efficient Large-Scale Identification of IoT Devices via Passive DNS Traffic Analysis](https://doi.org/10.1109/EuroSP48549.2020.00037) | IEEE EuroS&P 2020 | [Résumé et introduction](https://alrawi.io/static/papers/IoTFinder-ESP20.pdf) |
| 3 | K. Kostas et al. [GeMID: Generalizable Models for IoT Device Identification](https://doi.org/10.1016/j.iot.2025.101806) | Internet of Things 34, 2025 | [Notice et méthode](https://arxiv.org/pdf/2411.14441) |
| 4 | D. Kumar et al. [All Things Considered: An Analysis of IoT Devices on Home Networks](https://www.usenix.org/conference/usenixsecurity19/presentation/kumar-deepak) | USENIX Security 2019 | Résumé des actes |
| 5 | W. He et al. [Can Allowlists Capture the Variability of Home IoT Device Network Behavior?](https://www.blaseur.com/papers/eurosp24-firewalls.pdf) | IEEE EuroS&P 2024 | Résumé et programme |
| 6 | S. Ahmed et al. [Security Compliance of IoT Devices with the UK PSTI Act: A Comparative Analysis](https://repository.londonmet.ac.uk/10420/) | IEEE International Conference on Cyber Humanities 2025 | Résumé du dépôt universitaire |
| 7 | S.-C. Huang et al. [Trust but Verify: An Assessment of Vulnerability Tagging Services](https://www.usenix.org/conference/usenixsecurity25/presentation/huang-szu-chun) | USENIX Security 2025 | Résumé éditeur |
| 8 | Y. Wu et al. [Your Firmware Has Arrived: A Study of Firmware Update Vulnerabilities](https://www.usenix.org/conference/usenixsecurity24/presentation/wu-yuhao) | USENIX Security 2024 | Résumé éditeur |
| 9 | C. Qin et al. [User-Space Dependency-Aware Rehosting for Linux-Based Firmware Binaries](https://www.ndss-symposium.org/wp-content/uploads/2026-s249-paper.pdf) | NDSS 2026 | Résumé et extraits p. 2 et 9 |
| 10 | A. P. Mathur et N. O. Tippenhauer [SWaT: a water treatment testbed for research and training on ICS security](https://ieeexplore.ieee.org/abstract/document/7469060/authors) | IEEE CySWater 2016 | Résumé IEEE indexé |
| 11 | H.-K. Shin et al. [HAI 1.0: HIL-based Augmented ICS Security Dataset](https://www.usenix.org/conference/cset20/presentation/shin) | USENIX CSET 2020 | Résumé éditeur |
| 12 | H. C. Ukwuoma et al. [Analysis of digital twin and its physical object: exploring the efficiency and accuracy of datasets for real-world application](https://doi.org/10.1016/j.dsm.2024.04.002) | Data Science and Management 7(4), 2024 | Résumé, discussion et conclusion |
| 13 | E.-J. Pérez-Pérez [Artificial Intelligence, Digital Twins, and Cyber-Resilience in Water Distribution Systems: A Critical Narrative Review with a WDT Benchmark Case Study](https://doi.org/10.3390/eng7100564) | Eng 7(10), 2026 | Résumé et étude de cas §8.2 |
| 14 | G. Deng et al. [PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing](https://www.usenix.org/conference/usenixsecurity24/presentation/deng) | USENIX Security 2024 | [Résumé et introduction p. 848](https://www.usenix.org/system/files/usenixsecurity24-deng.pdf) |
| 15 | A. K. Zhang et al. [Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models](https://openreview.net/pdf/bfc791709f1adc264c98100a9d3db7c201c42b48.pdf) | ICLR 2025 | [Extraits p. 1 et 3 et site des auteurs](https://cybench.github.io/) |
| 16 | B. Singer et al. [Incalmo: An Autonomous LLM-assisted System for Red Teaming Multi-Host Networks](https://ieeexplore.ieee.org/abstract/document/11573490/authors) | IEEE S&P 2026 | [Résumé IEEE et programme](https://sp2026.ieee-security.org/program.html) |
| 17 | T. Shi et al. [CyberGym-E2E: Scalable Real-World Benchmark for AI Agents’ End-to-End Cybersecurity Capabilities](https://proceedings.mlr.press/v306/shi26r.html) | ICML 2026 | Résumé des actes |
| 18 | J. Peng et al. [LLM-Based Automated Penetration Testing](https://arxiv.org/abs/2612.28153) | Prépublication, 17/12/2026 | Résumé |
| 19 | M. Takaronis et al. [ICSSPulse: A Modular LLM-Assisted Platform for Industrial Control System Penetration Testing](https://arxiv.org/abs/2602.20663) | Prépublication, 24/02/2026 | Résumé indexé |
| 20 | G. Keppler et al. [CritBench: A Framework for Evaluating Cybersecurity Capabilities of Large Language Models in IEC 61850 Digital Substation Environments](https://arxiv.org/abs/2604.06019) | Prépublication, 07/04/2026 | Résumé indexé |
| 21 | F. A. Pironti et al. [ALIoTh: Orchestrating Multi-Agent LLMs for Autonomous IoT Penetration Testing](https://doi.org/10.1109/NOMS69089.2026.11668188) | IEEE NOMS, mai 2026 | [Notice IEEE et résumé indexé](https://arxiv.org/abs/2611.25809) |
| 22 | K. Swinea et al. [VEXAIoT: Autonomous IoT Vulnerability EXploitation using AI Agents](https://arxiv.org/abs/2607.09653) | Prépublication, 10/07/2026 | Résumé indexé |
| 23 | A. ElZemity et al. [APIOT: Autonomous Vulnerability Management Across Bare-Metal Industrial OT Networks](https://arxiv.org/abs/2605.02346) | Prépublication v2, 18/09/2026 | Notice et résumé v2 |
| 24 | Q. Zhan et al. [InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents](https://aclanthology.org/2024.findings-acl.624/) | Findings of ACL 2024 | Résumé des actes |
| 25 | E. Debenedetti et al. [AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents](https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html) | NeurIPS 2024 | Résumé des actes |
| 26 | E. Debenedetti et al. [Defeating Prompt Injections by Design](https://arxiv.org/html/2503.18813v1) | Prépublication v1, 24/03/2025 | Résumé et §3–3.1 |
| 27 | K. Zhu et al. [MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents](https://proceedings.mlr.press/v267/zhu25z.html) | ICML 2025 | Résumé des actes |
| 28 | J. A. dos Santos Barbosa [From Capability to Assurance in Autonomous Penetration-Testing Harnesses: A Framework and Reference Implementation](https://arxiv.org/abs/2609.22664) | Prépublication, 19/09/2026 | Résumé indexé |
| 29 | E. Ho [Measuring Safety in Autonomous Penetration Testing](https://web.stanford.edu/class/cs321m/cs321m-projects/Ho2026.pdf) | Projet de cours Stanford CS321M, 2026 | Résumé p. 1 |
| 30 | L. E. Erdogan et al. [TinyAgent: Function Calling at the Edge](https://aclanthology.org/2024.emnlp-demo.9/) | EMNLP 2024, démonstrations | Résumé, figure 2 et tableaux 1–2 |
| 31 | I. Ong et al. [RouteLLM: Learning to Route LLMs with Preference Data](https://openreview.net/pdf?id=8sSqNntaMr) | ICLR 2025 | Résumé et introduction indexés |
| 32 | W. Hu et al. [How Do Prompt Variations Affect Energy Consumption in On-Device LLMs?](https://aclanthology.org/2026.emnlp-main.2460/) | EMNLP 2026 | Résumé éditeur |
| 33 | S. Kapoor et al. [AI Agents That Matter](https://arxiv.org/html/2407.01502v1) | Prépublication, 01/07/2024 | Sections 2 et 5 |
| 34 | S. Rabanser et al. [Towards a Science of AI Agent Reliability](https://proceedings.mlr.press/v306/rabanser26a.html) | ICML 2026 | Résumé des actes |
| 35 | L. Kersten et al. [Give Me Structure: Synthesis and Evaluation of a (Network) Threat Analysis Process Supporting Tier 1 Investigations in a Security Operation Center](https://www.usenix.org/conference/soups2023/presentation/kersten) | SOUPS 2023 | Résumé éditeur |
| 36 | J. Bono [Randomized Controlled Trials for Phishing Triage Agent](https://arxiv.org/html/2511.13860v1) | Prépublication, 17/11/2025 | Résumé et plan expérimental |
