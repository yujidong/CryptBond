# Preprint Status Audit

Date: 2026-12-09

## Method

The cited arXiv-labelled works were searched by exact title, with additional conference and publication queries. Author pages, arXiv records, conference/DOI evidence, and a Crossref proceedings query were used where available. A missing formal version in this search is not evidence that a paper was rejected or is still under review.

| Citation key | Title | Search result | Action |
|---|---|---|---|
| foerster2026camels | CaMeLs Can Use Computers Too: System-level Security for Computer Use Agents | **NeurIPS 2026**, confirmed by an author publication page: https://www.floriantramer.com/publications/camels26/ | Changed from arXiv preprint to NeurIPS 2026 in `references.bib`. |
| zhu2025miniscope | MiniScope: Authorizing Agents with Least-Privilege Permissions (arXiv v2; v1 was titled "A Least Privilege Framework for Authorizing Tool Calling Agents") | No formal publication located in the title and conference searches. Current record: https://arxiv.org/abs/2512.11147 | Retain as preprint; do not infer rejection. Title and author order follow v2. |
| deng2025agentic | Agentic Services Computing | No formal publication located. Current record: https://arxiv.org/abs/2509.24380 | Retain as preprint. |
| liu2023prompt | Prompt Injection attack against LLM-integrated Applications | No formal publication located in title, NDSS, and publisher searches. Current record: https://arxiv.org/abs/2306.05499 | Retain as preprint; age alone does not establish rejection. |
| shi2025progent | Progent: Securing AI Agents with Privilege Control | The latest arXiv HTML displays a CCS conference marker: https://arxiv.org/html/2504.11703v3. No official page with a verified year and DOI was located, and a Crossref proceedings-article query returned no record. | **Conference information pending.** Do not assign a year or DOI without an official record; retain as preprint for now. |

## Result

CaMeLs is now cited as a NeurIPS 2026 publication. The final reference list has 41 entries, four of which are arXiv preprints. Five preprints (AgentGuardian, Before the Tool Call, ceLLMate, the OpenClaw security analysis, and ODCV-Bench) were removed because their claims were not needed; their citation keys were removed from the bibliography. Progent remains pending rather than being assigned an unverified conference year.

## Re-verification on 2026-12-02 and 2026-12-09

All 41 cited entries were checked again against Crossref, the arXiv abstract pages, the OpenReview API, and the three incident pages. No cited arXiv-labelled entry has a formal publication that could be located, so the four preprints stay preprints. The following records differ from the bibliography and were corrected.

| Citation key | Correction | Record opened |
|---|---|---|
| li2025vision | The chapter is by Huang, Li, Cai, Li, Xu, Tang, Zhang, and Liu (ICECCS, LNCS, pp. 467–472). Three names in the old list are not authors of the chapter. | https://api.crossref.org/works/10.1007/978-3-032-00828-2_25 |
| foerster2026camels | NeurIPS 2026 main-conference poster; author order follows arXiv v3 and OpenReview. | https://api2.openreview.net/notes/search?term=CaMeLs+Can+Use+Computers+Too |
| zhu2025miniscope | Title and author order follow arXiv v2 (6 Oct 2026). | https://arxiv.org/abs/2512.11147 |
| deng2025agentic | Author list follows arXiv v3 (4 Jul 2026): nine authors. | https://arxiv.org/abs/2509.24380 |
| zhang2024agent | The OpenReview record of the ICLR 2025 paper is V4y0CpX4hK; the link is corrected. | https://api2.openreview.net/notes/search?term=Agent+Security+Bench |
| covington2001securing | The fourth author is Anind K. Dey. The Crossref record carries the misspelling "Dev". | https://www.cs.cmu.edu/~anind/publications.html |
| ferraiolo1995role | Three authors, pp. 241–248, 11th Annual Computer Security Applications Conference; no DOI exists. | https://csrc.nist.gov/publications/detail/conference-paper/1995/12/15/role-based-access-control-rbac-features-and-motivations |
| lindqvist2006mandatory | Master's thesis, Umea University. The former journal name and volume were the postal address "SE-901 87". | https://patents.google.com/scholar/13411304329532874016 |
| eaman2017review | MCETECH 2017, Lecture Notes in Business Information Processing, pp. 116–135, DOI 10.1007/978-3-319-59041-7_7. | https://api.crossref.org/works/10.1007/978-3-319-59041-7_7 |
| kroll2018accountable | Workshop on Encryption and Surveillance, 19 Aug 2018, Santa Barbara, co-located with CRYPTO 2018; no pages or DOI. | https://crypto.iacr.org/2018/affevents/legal/page.html and https://jkroll.com/jkroll-cv.pdf |
| salaun2024landlock | SSTIC 2024, Rennes, talk on 6 June 2024 with a full paper. | https://www.sstic.org/2024/presentation/landlock-design/ |
| buhler2025securing | vol. 3, no. FSE, pp. 2141–2164. | https://api.crossref.org/works/10.1145/3808103 |
| kuntz2025os | NeurIPS 2025 Datasets and Benchmarks Track, pp. 50396–50427. | https://api.crossref.org/works/10.52202/085713-1502 |
| chhabra2025agentic | vol. 14, pp. 49455–49482. | https://api.crossref.org/works/10.1109/ACCESS.2026.3675554 |
| singh2026mcp | vol. 7, pp. 504–513, DOI 10.1109/OJCS.2026.3664314. | https://api.crossref.org/works/10.1109/OJCS.2026.3664314 |
| debenedetti2025camel | SaTML 2026, pp. 587–618. | https://api.crossref.org/works/10.1109/SaTML68715.2026.00040 |
| mit2026sol | The title is the title of the AI Incident 1671 page; the former title does not occur on it. | https://airisk.mit.edu/ai-incidents/1671-openai-gpt-5-6-sol-agent-reportedly-deleted-most-files |

DOIs were added for the entries that have one (Bellare 2006, Macaroons, Lampson 1973, Hu 2015, LeMay 2021, Tsai 2025, and Zhang 2025). IEEEtran.bst does not print DOI fields, so they are kept for metadata interchange only. Titles are brace-protected so that IEEEtran.bst keeps the capitalization of acronyms. Entries with more than six authors print as the first author followed by et al., which the IEEE reference guide permits; the full author lists were checked before this reduction.

The descriptions of the three incidents were compared with the cited pages. The Replit article reports a live database deleted despite a directive to make no further changes and does not describe a misinterpretation of the task; the manuscript sentence now says that. The AI Incident 1671 page reports the misexpanded $HOME and the deleted home directory, and cites the GPT-5.6 system card for the use of credentials beyond what the user had authorized; the response letter now attributes the second point to the system card. The OpenAI disclosure names the models as the actor, describes a zero-day in a package-cache proxy, and states that deployment safeguards were switched off for the evaluation; the text now says that models reached, rather than affected, external production systems and that the record names the weakness in the containment boundary.

Two items remain unverified: the LNCS volume of the ICECCS proceedings and of MCETECH 2017 are not given by Crossref and are omitted, and a search summary that Progent was accepted at CCS 2026 has no official record.
