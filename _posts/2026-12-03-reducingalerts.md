---
layout: post
title: "Reducing Security Alerts Isn't the Same as Reducing SOC Work"
date: 2026-12-03
tagline: "How to evaluate security-alert filtering without confusing lower alert volume with better detection or saved analyst effort."
image: /IMG/120326.jpg
tags: [Detection Engineering, Security Operations, Evaluation]
---

Suppose your SOC is drowning in alerts from a nightly automation job. The privileged-role grants are real, the detector is working exactly as designed, and the organization has already established that the activity is expected. Someone proposes a simple fix: suppress grants made by that automation identity during its scheduled window.

Six months later, the alert volume is down 60%. The change is being called a success.

But what exactly succeeded? Did the SOC eliminate unnecessary work? Did it make detection less effective? Did it do both? Neither? And what evidence would let you distinguish those outcomes?

There are two separate decisions hiding inside that question. The first is whether the evidence justifies accepting a particular risk in exchange for an expected benefit. The second is whether the benefit actually materialized without violating the conditions under which the change was approved.

Let's play around with that. I'm going to follow one theoretical suppression change from proposal through evaluation and deployment. We'll start with a small cohort where every label is stipulated, so the arithmetic can be checked. Then we'll look at what the comparison can actually establish, what it leaves unresolved, and how the first version's failure informs a narrower revision. A second cohort will show what a stronger result looks like. The goal is to separate what the evidence supports from what we might be tempted to claim.

<br>

**The short version**

A paired comparison on the same inputs can identify how a change moved true- and false-positive counts, because the units both versions agree on cancel out of the difference. That is a real, bounded result; it does not require you to solve production ground truth first. With an independently enumerated frame, evaluable outcomes and adequate reference labels, you can also compute within-frame rates. Unresolved labels may leave bounds. The arithmetic alone does not establish production rates, the importance of what you lost, or the work you saved.

Conditional risk acceptance and demonstrated improvement need different evidence. A prior record makes the original rationale easier to audit. It neither proves delivery nor makes unexpected benefits invalid.

<br>

**The change, stated precisely enough to evaluate**

The original rule, call it R0, surfaces one finding for every privileged-role grant. The reason that rule exists is not in dispute - adding roles to an account is [a documented persistence and privilege-escalation technique](https://attack.mitre.org/techniques/T1098/003/), cataloged by MITRE as Account Manipulation: Additional Cloud Roles, with procedure examples ranging from adding a global administrator in a cloud tenant to assigning tenant-root-level management permissions. Watching privileged grants is not a controversial thing to do.

The proposed rule, R1, keeps the raw qualification exactly as it is and suppresses the finding when two conditions both hold: the actor matches a registered automation identity, and the operation falls inside that identity's scheduled window. Nothing about how the rule recognizes a privileged grant changes. The predicate that decides whether to *surface* changes.

That distinction matters more than it looks. R1 is a stateless post-filter applied to R0's output, which means it inherits a structural property: every unit R1 surfaces must also be a unit R0 surfaces. R1's output is a subset of R0's. If you run both over the same recorded inputs and find even one unit where R1 fired and R0 didn't, you have not discovered that suppression improved detection. You have discovered that something else changed too - a non-deterministic input, a different deduplication key, a grouping boundary that moved, an engine behavior you didn't pin. That cell is a free integrity test on your whole comparison, and I'd look at it before looking at anything else.

I'm deliberately picking a broad suppression predicate. "Registered automation identity plus scheduled window" is easy to express and removes a block of findings in this example. I'm not holding it up as a good design - its failure mode is instructive, and the evaluation reasoning has to work on changes you don't already know the answer to.

<br>

**What exactly are you calling a false positive?**

Before you can say the suppression removed false positives, you have to say what a false positive is here, and the honest answer is that the term is doing at least four jobs at once.

The most directly relevant public work on this is [Alahmadi, Axon and Martinovic's USENIX Security 2022 study of how SOC practitioners actually talk about alarms](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi). Their interviewees drew a line the metric doesn't. One participant, labeled C5 in the paper, described [what they called a benign trigger](https://www.usenix.org/system/files/sec22-alahmadi.pdf): "the condition is perfectly matched, and the filter as such works, but the circumstances are completely legitimate. This is benign, because the purpose is business-justified, and it's not malicious, it just manifests in the same way as particular malware would." Another, G19, gave the example of signatures that fire constantly on vulnerable Java versions - "they're always doing exactly what they should do" - and the volume being a property of the estate rather than a defect in the signature.

That is precisely our nightly automation: the grants it makes are real privileged-role grants, the rule is correct about the behavior, and the organization doesn't want to look at them.


The paper's famous 99% figure needs the same care. It comes from [one interviewee describing their own SOC's alarms](https://www.usenix.org/system/files/sec22-alahmadi.pdf), not from a measurement of detector performance. The authors found that the reported false positives were largely benign triggers, and explicitly cautioned that their small, non-random sample did not support generalizable conclusions. The useful finding is the distinction between a technically correct alert and an operationally unwanted one. The 99% figure is not a prevalence estimate.


That distinction leaves us with a more basic question: what exactly are we trying to label? There are at least four separate questions we could ask about an operation:

- **Behavior validity.** Did the stated observable behavior occur - was this actually a privileged-role grant?
- **Security condition.** Was the precisely defined malicious condition present?
- **Authorization.** Was this particular action authorized, as opposed to being performed by an account that is ordinarily authorized to do things like it?
- **Actionability.** Did the finding require action under the analyst handling policy in force at the time?

For everything that follows I'm evaluating against the security condition, and defining it as: *a malicious privileged-role grant*. Not the occurrence of a privileged-role grant. That choice has immediate consequences. A legitimate privileged grant by a real administrator is a correct behavior match and a *negative* for this target. R0 is not wrong about it. R0 never claimed it was malicious - it claimed a privileged grant happened, which it did.

The FDA's [statistical guidance on reporting results from diagnostic test studies](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) is useful here, not because a SOC is a clinical lab but because it separates accuracy from agreement when a new test is compared with an existing one. Its definition of a false positive is uncompromisingly relative: "a positive test result for a subject in whom the condition of interest is absent (as determined by the designated reference standard)." Relative to what is therefore the question you answer before you count anything. Compare only R1's output against R0's output and what you have is disagreement, not error, because neither one is a reference for the other.

That is a limit on comparator-only evidence, not a proof that a SOC can never have a false positive. The guidance defines a reference standard as the best available method, not necessarily a perfect one, and allows a constructed standard when an existing one is unsuitable or unavailable. My adaptation here is to assemble case evidence, authorization for the particular grant and provisioning history into a reference procedure with explicit criteria and limitations. Those records can support a label; merely naming them does not make the label correct. The procedure must establish the target condition independently of the filter's trust assumption.

Which brings up the trap that decides whether this evaluation is worth anything. The guidance warns against comparing a new test to a procedure that incorporates the new test's own outcome, because "any non-reference standard created in this manner will likely be biased in favor of the new test." Our suppression predicate is *automation identity plus scheduled window*. If the evidence you use to label a suppressed unit negative is "it matched a registered automation identity during its scheduled window," you have used the filter as its own proof and the evaluation is finished before it started. It will agree with the filter on every suppressed unit by construction, whatever the filter happens to be doing.

The labels have to come from somewhere else: the change-management record authorizing that specific grant, the deployment system's run log showing the job that was supposed to produce it, the receiving principal's provisioning history, the interactive session evidence, the eventual case file. Independent of the predicate, or the number at the end is decoration.

Keep the original analyst disposition too, with a versioned mapping to the target label rather than an assumed equivalence. "Closed - benign" and "not actionable" are facts about what the SOC decided under a particular handling policy. They are evidence about the maliciousness label; they are not the label. When the handling policy changes, review the mapping and version any change so you can tell later which one moved.

<br>

**The unit you count, and the frame you count it in**

Now the part that quietly determines every percentage that comes out of this.

In the cohort below, one of the operations - call it A1 - arrives as three duplicate raw records. Same grant, three copies, for whatever ordinary pipeline reason. It is one operation. The surfacing rule does not change anywhere in what follows: at most one finding per operation, so R0 emits five findings and R1 emits two, a reduction of 3/5, exactly 60%. But those five findings stand for seven raw rows and those two stand for four. A report that counts the rows represented rather than the findings emitted shows seven down to four, a reduction of 3/7, about 43%.

Nothing about the world changed between those two sentences, and no rule changed either. The same three operations were removed and the same deduplication applied; only what got counted moved. A 60% reduction and a 43% reduction are both true, of different units. Declare the unit before you compute anything, because otherwise the choice gets made later by whoever is assembling the summary, against two numbers they can already see.

Several units are available and they answer different questions. The raw record is a collected row, possibly duplicated, possibly one fragment of an operation - fine for ingestion checks, not an attack trial. The canonical operation is a single assembled action, defined independently of either rule's output, which makes event-level pairing possible. The entity-window is a declared entity plus a declared interval, useful when the logic has state or thresholds. The alert is an emitted finding: a valid frame for alert precision and burden, but insufficient for full-opportunity recall or false-positive rates because non-alerted opportunities are missing. The episode or case is a group under a declared association rule; several alerts about one intrusion are not several detected intrusions.

I'm using the canonical operation, assembled from the records independently of either rule, with at most one surfaced finding per operation.

Then there's the frame. The cohort below includes six operations, including A4, an ordinary-role grant that neither version surfaces. That cell is known because I enumerated every recorded role-grant operation in the window, privileged or not. A false-positive rate needs all reference-negative opportunities in its named population. An old-only negative is a true negative for R1; a new-only negative would be a true negative for R0. Neither-fired negatives are true negatives for both. Only the shared nonoutputs necessarily sit in the neither-fired cell.

With only the output union, you can compute conditional rates for that selected subset when its labels support them. You cannot treat it as the original opportunity population: the neither-fired cell is *unavailable*, not zero. Shared misses among evaluable in-frame units belong there. Malicious activity outside the recorded frame is not represented by any cell.

Declare eligibility before evaluating either version, and retain exclusions and unevaluable runs with their reasons. A unit with a resolved *rule outcome* but an unresolved *reference label* belongs in the output table with an unknown-label column. A unit for which the rule could not reach a binary decision belongs in the enumeration but outside those binary outcome cells. Selection is a third issue: the guidance describes [spectrum bias](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) when important population subgroups are missing, including studies where "eliminating the difficult cases produces an overly optimistic picture of how the device performs in actual use."

The guidance separately warns that discarding equivocal *test results* "will likely result in biased performance estimates." That is not the same as an unresolved reference label, and neither establishes a universal direction of bias when unknowns are filled in or dropped. Keep the causes separate. The worked examples below show why that distinction changes the answer.

<br>

**Four clocks, and why they keep getting collapsed into one**

Keep four times separate, because each answers a different question.

- **Event time.** When the grant happened.
- **Output deadline.** The point by which a finding must surface to count as detected for the binary endpoint used here. This is a chosen criterion: a later finding may still be worth acting on. Detection latency can also be compared, but it is a different endpoint.
- **Label time.** When the reference evidence established the target label.
- **Observation end.** When you stopped looking.

The interesting one is the gap between event time and label time. In the cohort below, A3 is a unit whose malicious label comes from case evidence that didn't exist until well after the event. That is entirely legitimate as a way of establishing that a historical miss occurred. It is not legitimate as an input to the historical detector. The two are easy to blur, and the blur runs in both directions.

Running it forward: if your replay joins the automation registry *as it is today*, and that registry was cleaned up after the incident to remove the identity the attacker borrowed, then R1 in replay suppresses fewer units than R1 would have suppressed in production. Your replay has quietly been given the answer. Every lookup, enrichment and classification the rule touches needs an as-of policy pinned to decision time, and if you can't reconstruct the as-of state for some of them, that is a limitation on the result rather than a detail to skip.

Running it the other way: a unit whose reference label remains unresolved at observation end is not thereby a false negative. It is unknown. Time-to-event analysis needs a defined event and an observation mechanism; right-censoring means the event was not observed before follow-up ended, not that it must eventually occur. A5 below has insufficient evidence about this particular operation, not an established time-to-discovery setup. Calling it right-censored would disguise the evidence gap as a timing problem. Calling it negative would substitute an assumption for evidence. Publish an as-of label snapshot, keep revisions, and let later evidence change a past label without leaking backward into historical detector inputs.

<br>

**The audit itself**

The design I'd run first here is the cheap one: freeze both versions, replay them over the same held-out eligible cohort, enumerate the four output cells, and review every disagreement. The FDA guidance describes the same shape in its own domain - apply the reference standard ["to all subjects where the new test and the comparative method disagree and to a random sample of subjects where they agree"](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) - concentrating expensive verification where the decisions actually differ.

What has to be pinned for the comparison to mean anything:

- The two rule versions and the declared change, frozen. Input identities, parser and schema versions, exogenous lookup histories, the enrichment available at decision time, and the relevant engine behavior.
- Event time versus ingestion time, timezone, lookback, interval boundaries, scheduling, retries, late-arrival handling, warm-up history and initial state.
- Output identity derived from the underlying operation and evidence lineage, not from generated alert IDs, with one-to-many and many-to-one grouping relationships preserved rather than flattened.
- Retained evidence that distinguishes raw qualification, emitted output, suppression, deduplication, grouping, delivery time and execution failures. A run that failed is not a negative result, and a rule that suppressed is not a rule that didn't match.

And one check before interpreting anything: does replaying R0 reproduce what R0 actually did in production closely enough for the inference you want to draw? If it doesn't, explain the discrepancy before you attribute any of the difference to R1.

If the change were stateful rather than a post-filter - a suppression that counts per-identity per-day, say - the control problem changes shape. You cannot force both branches into identical state, because the state *is* the intervention. Initialize them comparably, let each evolve under its own semantics, and report the result as conditional on the reconstructed stream. Forcing equal state erases the thing you were trying to measure.

One limit no amount of care removes. A perfect replay of the recorded stream still does not reconstruct what would have happened with R1 live. R0 fired, somebody investigated, somebody maybe contained something, and those actions changed what the attacker did next and what evidence exists today. The recording is not a counterfactual.

<br>

**Six operations, every label stipulated**

_Editorial Note: Both cohorts in this article - the six operations here and the twelve later - are invented, along with every record count, suppression match, target label and rate derived from them. No query was run, no dataset exists, no organization is described, and none of it is an observed field result. What is not invented is the cited research, which is quoted as published, and the arithmetic, which was computed from these stipulated tables rather than asserted. The tables carry every input you need to check it. In a real cohort you would have to earn each of these labels from independent evidence, and the point of the walkthrough is largely how hard that is._

Six eligible canonical role-grant operations. Same records, same role classification, same as-of automation lookup, same clock, same deduplication, same output deadline, at most one surfaced finding per operation.

| Unit | Privileged grant | Suppression match | R0 surfaces | R1 surfaces | Target label |
| --- | --- | --- | --- | --- | --- |
| A1 (three duplicate records, one operation) | yes | no | yes | yes | positive |
| A2 | yes | yes | yes | no | negative |
| A3 | yes | yes | yes | no | positive |
| A4 | no | no | no | no | negative |
| A5 | yes | yes | yes | no | unknown |
| A6 | yes | no | yes | yes | negative |

The stipulated evidence behind each label, none of it derived from the suppression predicate: A1 is established malicious by independent case evidence. A2 is established legitimate by the deployment job record and the authorization for that specific grant. A3 was initially unknown and was later established malicious by case evidence showing an attacker operating through the automation identity inside its scheduled window. A4 is an ordinary-role grant, negative for this specifically defined target. A5 has matching automation metadata and insufficient evidence about this particular operation. A6 is an independently corroborated legitimate administrator action.

Cross those against the output cells at the later label snapshot:

| Cell | Units | Positive | Negative | Unknown |
| --- | --- | --- | --- | --- |
| Both surface | 2 (A1, A6) | 1 | 1 | 0 |
| Old only | 3 (A2, A3, A5) | 1 | 1 | 1 |
| New only | 0 | 0 | 0 | 0 |
| Neither | 1 (A4) | 0 | 1 | 0 |

<br>

<img width="1600" height="1200" alt="What Changed Between R0 and R1?" src="https://github.com/user-attachments/assets/7d5c037d-6573-40d8-a728-6abdfcdb8f62" />

<br>

"Surface" means a finding emitted after suppression. The raw qualification is identical in both versions - R1 still matches A2, A3 and A5, it just doesn't say anything about them. And the neither-row exists only because the six-operation frame was declared independently. From output alone it would read as unavailable.

Now the arithmetic, all of it checkable from the tables.

Surfaced operations go from five to two. That's a reduction of three, or 60% of five.

For the incremental counts, write $\Delta TP = P_{01} - P_{10}$ and $\Delta FP = N_{01} - N_{10}$, where 01 is the new-only cell and 10 is old-only. The agreement cells cancel - a unit both versions surface contributes identically to both, whatever its label - so the difference between the versions is entirely a function of the two disagreement cells. New-only is empty, as it must be for a stateless post-filter. So everything turns on the three old-only units, and one of them is unknown.

If A5 is positive: $\Delta TP = 0 - 2 = -2$ and $\Delta FP = 0 - 1 = -1$. If A5 is negative: $\Delta TP = 0 - 1 = -1$ and $\Delta FP = 0 - 2 = -2$. So the change lost between one and two true positives, and removed between one and two false positives.

Those are logical bounds over the two ways one label could resolve, not confidence intervals. There is no sampling here - the cohort is complete and every disagreement was reviewed. The uncertainty is about a label, not about which units got picked. And the two worst cases are mutually exclusive: $\Delta TP = -2$ requires A5 to be positive, $\Delta FP = -2$ requires it to be negative, so the honest pessimistic reading is one of $(-2,-1)$ or $(-1,-2)$, never $(-2,-2)$.

Precision on the whole emitted output, bounded by the unknown. R0 emitted five units: two known positive, two known negative, one unknown, so precision lies between 2/5 and 3/5. R1 emitted two: one positive, one negative, no unknowns, so 1/2 exactly.

And because the frame was enumerated rather than scraped from the output, the other rates are available too - computed, not estimated. One discipline first: A5 has one real label, so a completion applies to both versions at once. Letting each version take whichever completion flatters it is arithmetic about two different worlds. Under A5-negative the cells are R0 (TP 2, FP 3, FN 0, TN 1) and R1 (1, 1, 1, 3); under A5-positive, R0 (3, 2, 0, 1) and R1 (1, 1, 2, 2). The within-frame false-positive rate falls either way, 3/4 to 1/4 or 2/3 to 1/3. Within-frame recall falls either way, 1 to 1/2 or 1 to 1/3. Precision's direction remains unresolved: 2/5 to 1/2 is a rise, 3/5 to 1/2 is a fall. One unlabeled unit out of six, and the direction of the headline metric is undetermined.

Now the trap. If you compute precision on only the units that got resolved, R0 is 2/4 and R1 is 1/2. Both 50%, so "no change in precision" - which is not what either completion says. Dropping the unknown replaced an undetermined direction with a confident flat line. The error can run either way: 1/2 overstates R0 if A5 was negative and understates it if A5 was positive. Here, dropping the unknown turns a range into a point, not necessarily a flattering one.

It doesn't hide everything, though. $\Delta TP$ and $\Delta FP$ still carry the real losses under either completion - at least one corroborated positive gone, at least one corroborated negative removed. The resolved-subset number conceals the rate direction, not the incremental counts. Report the fractions next to the percentages anyway: [the guidance recommends giving both](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) as general reporting practice rather than as a remedy for this particular failure, but 2/5 to 3/5 is harder to misread than "40 to 60 percent," and a reader who can see the denominator can ask what the missing fifth unit was.

<br>

**What the arithmetic identifies and what it does not**

Within these six operations, under these labels, at this output deadline, the false-positive rate falls and recall falls with it. Precision's direction remains unresolved. The decisive loss is A3: an attacker operating through the automation identity, inside its window, exactly the shape the predicate was built to ignore. This is a lost malicious-grant finding, not proof that the entire intrusion would have been missed.

The comparison gives us a precise answer about these six operations. It does not give us a complete answer about the detector. To see where that boundary sits, separate the questions the table can answer from the ones that require a wider population or a different kind of evidence.

Note that before A3's later evidence arrived, this same comparison would have shown two unknowns in the old-only cell and no identified positive loss at all. It would not have shown that the change was safe. It would have shown unresolved risk, and the difference between those two readings is the whole reason label maturity has to be reported rather than assumed.

**Production recall:** The comparison has not established production recall. The frame is *recorded role-grant operations*, and R0 surfaces every privileged grant in it by construction. A malicious privileged grant that produced no record cannot enter that denominator. Report the within-frame fractions with their frame attached; a bare "50% recall" loses the distinction between those recorded operations and all the opportunities you might care about.

**Production false-positive rate:** It has not established a production false-positive rate either. A4 supplies a shared true negative; A2, and A5 if negative, supply additional true negatives for R1. An output-union analysis would retain those version-specific true negatives but omit A4. Its $FP/(FP+TN)$ would be conditional on output selection, not the rate over all six eligible operations. The missing full-frame denominator does not make every selected-frame calculation impossible; it changes what that calculation describes.

**Precision and false-positive rate:** Precision and false-positive rate are not interchangeable. In other words, keep $FP/(FP+TN)$ and $FP/(FP+TP)$ apart while you are at it. They answer different questions, and the second moves with class balance even when nothing about the detector changes. Saito and Rehmsmeier's [simulation study of precision-recall versus ROC on imbalanced data](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0118432) makes the mechanism visible: holding the class-conditional score distributions fixed and changing only the number of negatives from 1,000 to 10,000, "the ROC plots are unchanged between balanced and imbalanced datasets" while precision - which they note "is also equivalent to positive predictive value" - is not. Their result is conditional on that construction and the domain is bioinformatics, not alert queues. What transfers is a mechanism rather than a law: a shift in your benign mix *can* move precision with no rule change, and whether a particular shift does depends on where the new volume lands relative to the score distribution. Not every workload change moves it.

**Retention and recall:** Retention is agreement with R0. It is not recall. You can compute 2/5, the fraction of R0-surfaced units that R1 also surfaces. That is agreement with R0, not recovery of independently established positives. R0 is not a reference standard, and the FDA guidance is unusually direct about what agreement buys you: ["Two tests could agree and both be wrong."](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) Their worked three-way table makes it concrete - in their example the new test and the comparator agree on 211 of 220 subjects, and on seven of those they are both wrong. Agreement describes the change, not its correctness.

**The importance of the loss:** Finally, the counts do not tell you the relative importance of what was lost and gained. Losing one positive and removing one negative is not a wash. It is a trade whose terms are set by what that positive was, and nothing in $\Delta TP = -1$ tells you.

If you need population error rates, a wider verification design is needed. One approach starts with an independently enumerated opportunity frame and both versions run over every eligible unit. Review disagreements *and* a probability sample of agreements, including the neither-fire cell, retaining stratum sizes, selection probabilities and unresolved outcomes. For simple random review of $n_h$ units from a stratum of $N_h$, keep the inclusion probability $n_h/N_h$ and the weight $N_h/n_h$. Do not recompute weights over only successful reviews; that silently reweights toward cases that were easy to resolve.

Note what you borrow along with those formulas: [the guidance states its own scope limit plainly](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/statistical-guidance-reporting-results-studies-evaluating-diagnostic-tests-guidance-industry-and-fda) - "we also assume throughout that your study data do not include multiple samples from single patients." Grants from one pipeline run or alerts from one episode are not literally repeated patient samples. They can, however, be dependent observations. Where units cluster like that, account for the dependence rather than defaulting to an alert-row binomial interval. Weighting handles selection under stated assumptions. It does not supply missing evidence or repair a circular reference procedure.

<br>

**"Something else would have caught it"**

Suppose the response to A3 is that the lateral movement detection would have caught it anyway. That deserves a test: a positive lost at one stage with an adequate second path is a different risk from one lost outright. I'd check four things.

**Timing.** Does the other signal arrive inside a window that is still acceptable for this finding? Acceptable, not identical - the deadline is a declared property of the finding, not of whichever detector produces it, and a later signal can still be coverage if the response it enables is still the one you wanted. If the role-grant finding was held to thirty minutes and the covering signal fires on a weekly hunt, that is a judgment about what the intervening week allows. Make it out loud; don't let a second detector's existence imply the deadline was met.

**Evidence.** Does the other path provide enough actionable context for the required response? It might establish which principal received which role, from which identity, under what authorization, or justify the response through different evidence. It need not reproduce the same fields, queue or investigation. But a detector name or a downstream artifact alone does not establish that a responder can take the required action in time.

**Dependency.** Does the covering detector make the trust decision that failed? A3's record exists and R0 matched it correctly. The failure was treating identity plus window as sufficient reason not to surface. Merely consulting the same registry does not reproduce that failure; applying the same exemption to the relevant signal would. A session-behavior detector might use the same log without applying that exemption. Inspect its actual decision logic and behavior on the relevant case. Independence here is relative to a named failure mode, not a universal requirement that detectors share no inputs.

**Observability.** What evidence survives suppression? Removing a finding does not necessarily remove raw records, label evidence or as-of registry history. Execution records can document the observed suppression decision. Without them, a deterministic decision can still be reconstructed when the inputs, version, state and execution environment are adequately pinned. Report that as reconstruction with its assumptions, not as an observed execution receipt. If neither adequate execution evidence nor faithful reconstruction is available, the historical decision remains unsupported. Other questions, such as labeling retained operations, may still be answerable. And the retrospective benefit claim needs work and quality evidence, not just the suppression decision.

Run these checks where retained evidence permits, and report what remains unresolved. "Something else covers it" should rest on what those checks establish, not simply on the existence of another detector.

<br>

**What would justify turning it on**

So: would I deploy R1 on this evidence? No - the predicate is demonstrably blind to an attacker operating inside it, and the cohort contains a corroborated example. But that is a conclusion about this predicate, not about suppression, and the more useful question is what the decision would need to look like if the evidence had come out differently.

A prospective decision is not a claim that the benefit occurred. It is a judgment that a named, bounded expected benefit is worth a named, bounded accepted risk, under constraints you can state, with conditions that would make you revisit it. Four things have to be on the table, and none of them is a universal number.

**What you are claiming the change does.** Not "reduces noise." On the six-operation cohort, R1 removes three of five surfaced findings: between one and two negatives, and between one and two positives. The within-frame false-positive rate and recall both fall; precision's direction is unresolved. Keep the paired label completions and fractions attached to that claim. Everything beyond the evaluated frame is an expectation.

**What you expect to get.** State something observable. Fewer surfaced findings is a legitimate volume objective, and it can be relatively cheap to check. It still needs safety constraints; the count alone says nothing about what was removed. Fewer triage tasks per shift is a different claim. Less re-handling of the same automation batch is narrower and more specific. Pick the one you mean, and collect evidence that measures it.

**What quality constraints hold.** Which findings or subtypes must not be lost, what timing is acceptable, what evidence completeness is required, what review obligation attaches to the suppressed population. These are organizational judgments; I'm not going to invent a tolerance for you. An unwritten constraint may still be corroborated later, but recording it now gives reviewers a stable basis for the comparison.

**Who accepts the remaining uncertainty.** Not a new approval board. Just clarity that the detection owner specifies the claim, the platform owner establishes that the comparison was fair, the review owner specifies how labels were adjudicated, the SOC owner speaks to the work, and somebody with the authority to accept risk accepts the part that is still unknown. On the cohort above, the thing being accepted is concrete: a filter that is blind to an attacker who operates through automation identities during their windows, with one corroborated instance already in hand.

There are honest decisions here other than yes and no. *Narrow* is right when the benefit concentrates in a subset you can support independently and the losses concentrate elsewhere. *Reject* is right when a declared quality or observability requirement is violated, or when the claimed benefit is unsupported - including an apparent improvement produced only by changed counting or labeling. Missing a dedicated decision log is not itself a rejection condition if adequate alternative evidence exists. *Collect more evidence* is right when the decisive gap is nameable: unresolved removed units, missing replay state, an unavailable frame for the claimed rate, immature labels, no effort measurement. "We need more data" does not name that gap.

The part I'd push hardest on is the reconsideration condition. What observation would make you turn this off? A corroborated suppressed positive. A drop in your ability to inspect the suppressed population. A change in the automation inventory that widens the predicate without anyone editing a rule. Write those conditions down before deployment so the later result meets a stable criterion. I'd rather have that record than rely on my own confidence that I haven't moved the goalposts.

<br>

**Six months later: the claim with a different warrant**

Now the second question, which needs a branch in the story before it can be asked at all. I just said I wouldn't deploy R1, and that decision stands. So suppose the cohort had come out differently - no corroborated positive in the old-only cell, the constraints satisfied, the decision going the other way - and the change has been live for six months. What would let you say it worked?

The unit, target definition, frame discipline, clock discipline, independent labels and preserved unknowns carry forward. But now you need observations from the deployment period, including the work and quality outcomes you expected to change. Re-running the tuning cohort can check implementation; it cannot establish what six months of deployment delivered.

The prospective warrant was conditional: *given what we observed, this trade is acceptable and here is what would change our minds.* The retrospective claim about delivery needs evidence that the expected benefit appeared within the stated quality constraints. Claiming the suppression caused that benefit needs a comparison capable of separating its effect from other changes.

A prior record fixes the measure and target and makes hindsight easier to detect. It is not the only possible evidence of the original intent: an unwritten expectation may be corroborated. Nor does a benefit have to be anticipated to be real. Keep what was intended, what was observed and what caused it distinct; do not let the most convenient counter answer all three.

Make that concrete. Suppose the chosen benefit is less re-handling of the nightly automation batch: the count of distinct triage episodes containing a registered-automation privileged grant falls by at least half, the median analyst touches per such episode falls, and the count of privileged-grant findings reopened after closure does not increase. The half threshold is a chosen criterion for this fiction, not a recommended effect size or a result inferred from the alert reduction.

Compare the six months before deployment with the first six months after, within the same declared estate and using the same episode-association and touch-counting rules. Count qualifying episodes opened in each period and measure their touches over the same declared follow-up from episode opening. For the reopening guardrail, count privileged-grant findings across that estate that were closed in each period and subsequently reopened, allowing the same declared follow-up after closure. This is a count, not a reopen rate. The review may have to wait for those follow-up periods to mature before declaring the criteria met. Alongside those three observations, review the suppressed population for lost findings and unresolved labels. An empty queue is not evidence that nothing important was removed.

One detail matters here: define the episode population independently of whether an alert surfaced. If an episode enters the measurement only because R0 or R1 emitted a finding, suppression can remove the episode from the denominator by construction. Use the underlying grant records and a consistent association rule to identify qualifying episodes in both periods, then measure the analyst work associated with them. Otherwise, the metric risks measuring which episodes remained visible in the queue rather than how much work the SOC actually performed.

Those observations can change with staffing, handling policy or workload composition. A comparable slice where the rule was held back, or a staged rollout, can help distinguish those explanations, subject to the causal-design conditions below. Meeting the numerical goals and attributing the change to R1 are separate judgments.

The retrospective claim can fail while the prospective decision was still reasonable. Judge the decision against the evidence available then, and the benefit against what happened afterward. A missed expectation alone does not establish negligence.

Shadow deployment is the obvious alternative when replay cannot reproduce current pipeline conditions. Running R0 and R1 against the live stream gives both versions real timing, ingestion, enrichment and state evolution, while R0 remains attached to the response process. But it still does not give you a counterfactual SOC. It also measures nothing about R1's labor, because nobody is working R1's queue. Shadow answers "what would R1 have emitted," a genuinely useful question. It does not answer "what would the shift have been like."

<br>

| Approach | What it can establish | What it cannot establish by itself | 
| --- | --- | --- | 
|  Paired replay  |  Differences in rule output on recorded inputs  |  The live counterfactual  |
|  Shadow deployment  |	What the revised rule would emit on live inputs  |  Actual analyst workload  |
|  Retrospective evaluation  |  Whether operational outcomes changed  |  Whether the suppression caused the change  |

<br>

<img width="1448" height="1086" alt="Three Methods, Three Answers" src="https://github.com/user-attachments/assets/fb7229be-0bd9-41a9-a41a-3ff3fb154e36" />

<br>

**Removed rows are not saved work**

Three rows disappeared from the queue. How much work did that save?

The arithmetic that gets done is removed alerts times average handling time. That is not nonsense - it is an estimate with an assumption inside it, namely that each removed row carried one average unit of work. State the assumption and you have a defensible back-of-envelope. Leave it implicit and you have a measurement that was never taken, wearing the clothes of one that was. Of the three suppressed units above, A2, A3 and A5, suppose they were three grants from a single nightly pipeline run that an analyst was already handling as one grouped batch - open it once, recognize the pattern, close the group. Then three removed rows removed one triage task, and the saving is one task, not three. Or they arrived separately and each cost a real investigation, in which case the multiplication was roughly right. Or they were already being auto-closed and nobody was looking at them at all, in which case the saving is near zero and the rows were never the problem.

<br>

<img width="1448" height="1086" alt="Three Alerts, One Potentially Avoided Task" src="https://github.com/user-attachments/assets/a4a921d7-7e5d-48b5-bb86-3c336b6e42e0" />

<br>

You cannot distinguish those possibilities from output counts. To measure the saving, follow the actual tasks: intake, association, investigation, escalation, quality review and reopened work. Count the quality side too, because work removed from triage can reappear as a longer investigation or reopened finding downstream. A claim of saved effort must account for that trade; a causal claim also needs a comparison designed to separate the suppression's contribution.

Maintenance belongs in that comparison. The narrower predicate below needs registration data kept accurate and a suppressed population that remains inspectable. Count initial evaluation separately from recurring registry maintenance, suppressed-population review and repeat evaluation. Keeping the rule text unchanged does not necessarily eliminate reevaluation work. Those costs and the quality outcomes belong beside the handling benefit, not outside it.

Keep one more thing separate: a rule-predicate change, a collection or pipeline change, output suppression or grouping, and analyst handling policy are different interventions. An uncontrolled before-and-after comparison cannot separate their effects when they change together. Staggering rollout, holding back a comparable slice or varying which change lands where can help, but the design still needs comparable groups or periods, checks on selection, concurrent changes and interference between groups, and assignment and analysis appropriate to the causal claim. Merely shipping on different dates does not establish attribution. It can simplify a rollback decision without resolving what caused the outcome.

<br>

**The revision, and what the first cohort can still tell you**

A3 exposes the weakness in R1: an attacker can use the same identity, during the same scheduled window, as the automation the rule trusts. The obvious response is to narrow the suppression predicate.

R1 suppressed any privileged grant made by a registered automation identity during its scheduled window. R1' adds two requirements: the granted role must appear on that identity's registered role allowlist, and the receiving principal must fall within its declared management scope. In other words, the rule suppresses only activity that matches both the identity's schedule and its registered responsibilities.

<br>

<img width="1600" height="1200" alt="Comparison of the original two-condition suppression rule with the revised four-condition rule, including the unresolved risk that an attacker could operate within the registered scope." src="https://github.com/user-attachments/assets/8f07f4f0-00a2-462f-b056-b8b0c793a715" />

<br>

I have not shown that R1' would have surfaced A3. The cohort stipulates a privileged grant, inside the window, by the automation identity, established malicious later by case evidence. It says nothing about which role was granted or who received it - exactly the facts R1' turns on. If the attacker granted an allowlisted role to a principal inside the declared scope, R1' would suppress A3 precisely as R1 did.

I could add missing facts in the revision's favor, but inventing the premise that makes your fix work is the failure this article is about. R1' is a narrowing hypothesis, not a demonstrated repair. It shrinks the suppressed region from anything this identity does in its window to the things it is registered to do. The residual risk is an attacker who stays inside that registration. Neither cohort establishes that R1' would surface such an action. H7 in the next section is a human administrator session; it is surfaced because it was never eligible for this suppression, not because R1' distinguished malicious from legitimate automation.

That is a bigger maintenance commitment. R1 needed an identity and schedule; R1' needs an accurate role set and target scope per identity. Define how absent, incomplete or stale registrations are handled. For an evaluated privileged grant, I'd surface when a complete, current registration cannot be established, consistent with requiring all four conditions before suppression. That choice has a price: legitimate unregistered grants remain visible work. A registry generated from deployment definitions and one updated by hand have different maintenance dependencies; neither should be assumed accurate merely because it exists.

The first cohort is now development evidence for R1', because its failure informed the revision. That does not guarantee good performance on it, especially while A3's decisive inputs remain unstated. It changes the claim a rerun can support.

Re-run it where the required inputs are available. It can check implemented conditions on those cases, expose an inverted predicate or an unintended change, and test the subset invariant. That is useful implementation and regression evidence, not proof of every semantic property and not an independent test of generalization. A case missing the new predicate's inputs cannot establish that the revision repaired it.

TESSERACT, [the malware-classification work of Pendlebury and colleagues](https://arxiv.org/html/1807.07838v4), states the corresponding constraints precisely in its own domain: training objects "must be strictly temporally precedent to the testing ones," test objects "must be from the same time window," and during tuning "no test information is used." Their empirical setting is Android applications, not role grants, and I'm transferring the discipline rather than any of their numbers. The adaptation to a hand-tuned rule is direct enough: use one period to find the problem and choose the fix, freeze the fix, evaluate on a later period, and pick the separation gap from the rule's actual lookback and state requirements rather than from a round number.

Keep the failed result. The record should say that R1 lost a corroborated positive and was revised, not rewrite that original evaluation as an R1' pass. Record the revision and its subsequent evaluation separately so the reason for the change remains visible.

The benchmark's label assumptions do not transfer with that discipline. Its labels come from antivirus consensus - zero detections for goodware, four or more for malware - with the ambiguous middle removed: "we exclude grayware from the sampling." The [extended version](https://arxiv.org/html/2402.01359v2), which revisits the earlier conclusions over a longer period and is the same research lineage rather than an independent replication, still says plainly: "we assume labels in datasets we use are correct." That defines the benchmark's evaluated population. It does not justify silently dropping A5 from the operational frame we declared.

<br>

**A second cohort, and a result worth defending**

The first cohort helped identify the weakness and shape the revision. It is now development evidence, not an independent test of the revised rule. Freeze R1' and evaluate it against fresh operations from a later period. Repeated executions of the same nightly pipeline are still part of the future workload; they are not leakage simply because the job is familiar. What matters is that the evaluation does not reuse the development evidence or borrow information that would not have been available at decision time.

_Editorial Note: Also entirely invented, and deliberately constructed as a favorable case so the reasoning can be examined without an obvious failure sitting in the middle of it. The changed cells below carry no unresolved labels, which is what makes the incremental counts come out exact; changed cells with unknowns in them produce bounds instead, as the first cohort did. Read this as a constructed best case rather than a typical one._

Twelve eligible canonical role-grant operations were enumerated for this period. Eleven of them turn out to be evaluable. The twelfth is in the table because leaving it out is the mistake this section is about.

| Unit | Context | R0 | R1' | Target label |
| --- | --- | --- | --- | --- |
| H1 | automation identity, in window, role on allowlist, target in scope | surfaces | suppressed | negative |
| H2 | same | surfaces | suppressed | negative |
| H3 | same | surfaces | suppressed | negative |
| H4 | same | surfaces | suppressed | negative |
| H5 | automation identity, outside its scheduled window | surfaces | surfaces | negative |
| H6 | automation identity, in window, role not on its allowlist | surfaces | surfaces | negative |
| H7 | human administrator session | surfaces | surfaces | positive |
| H8 | human administrator session | surfaces | surfaces | unknown |
| H9 | ordinary-role grant | no | no | negative |
| H10 | ordinary-role grant | no | no | negative |
| H11 | custom role with no classification entry | unevaluable | unevaluable | unevaluable |
| H12 | ordinary-role grant, later established as attacker-performed | no | no | negative |

Stipulated evidence, again independent of the predicate: H1 through H4 each have a change-management authorization for that specific grant, a matching deployment run log, and a provisioning record for the receiving principal. H5 was an operator running the pipeline by hand during an unrelated incident - outside the window, so R1' declines to suppress it, correctly and uselessly. H6 is a legitimate grant whose role was never added to the identity's registration, which is the registry gap arriving on cue. H7 is established malicious from the case file. H8 is a human session whose supporting evidence aged out before anyone looked, so its label is unknown.

H11 is a different kind of gap. Its role could not be classified as privileged or ordinary, so neither version reached a binary surfacing decision and the target label could not be established. The table retains it as unevaluable in all three columns. Even a later reference label would not invent a historical rule outcome. H11 remains in the twelve-operation enumeration and outside the binary contingency cells, leaving eleven evaluable operations. Counting it as a true negative would invent both a negative test outcome and a negative reference label. H12, by contrast, was attacker-performed but granted an ordinary role, making it negative *for this target*, not universally benign.

The cells over the eleven evaluable operations, with H11 set aside:

| Cell | Units | Positive | Negative | Unknown |
| --- | --- | --- | --- | --- |
| Both surface | 4 (H5, H6, H7, H8) | 1 | 2 | 1 |
| Old only | 4 (H1, H2, H3, H4) | 0 | 4 | 0 |
| New only | 0 | 0 | 0 | 0 |
| Neither | 3 (H9, H10, H12) | 0 | 3 | 0 |

R0 surfaces eight of the eleven evaluable operations; R1' surfaces four. That is a 50% reduction, smaller than the first cohort's 60%. The percentages describe each predicate on its own cohort, not a causal ranking between predicates. The cohorts differ in composition. A headline-only ranking would pick 60% without accounting for the positive loss behind it.

The incremental counts are exact: $\Delta TP = 0 - 0 = 0$ and $\Delta FP = 0 - 4 = -4$. Every changed unit is resolved. H8's unknown label cancels from the differences because it contributes identically to both versions, but it still bounds absolute precision: 1/8 to 2/8 for R0 and 1/4 to 2/4 for R1'.

Apply each completion to both versions. Under H8-negative, the cells over the eleven evaluable operations are R0 (TP 1, FP 7, FN 0, TN 3) and R1' (1, 3, 0, 7). Under H8-positive, R0 (2, 6, 0, 3) and R1' (2, 2, 0, 7). Precision doubles either way: 1/8 to 1/4, or 2/8 to 2/4. The within-frame false-positive rate falls either way: 7/10 to 3/10, or 6/9 to 2/9. Recall is unchanged at 1/1 for both versions if H8 is negative and 2/2 if it is positive.

Unlike A5, H8 does not leave the direction of the precision change open. It changes the absolute values, while both completions agree on improvement. An unresolved label is a reason to report what remains uncertain, not to withhold what the table establishes.

Resolved-subset precision would instead read 1/7 and 1/3, roughly 14% and 33%. As in A, dropping the unknown does not reliably flatter or deflate: 1/7 is above R0's 1/8 under H8-negative and below its 2/8 under H8-positive. Those point values describe the resolved subset, not the full emitted output.

So what can you say? This, and I'd defend it:

*Of twelve enumerated role-grant operations, eleven were evaluable and H11 had no binary rule outcome. On those eleven, at the shared output deadline and under the stipulated reference evidence, R1' removed four corroborated negative findings for the defined target and lost no positive. H8 remains unresolved in the shared output; either label completion leaves recall unchanged, lowers the false-positive rate and doubles precision within that evaluable frame.*

That is a genuine within-frame improvement derived from invented inputs, not an observed SOC outcome. The complete eleven-unit comparison has no sampling error; its unknown-label bounds are not confidence intervals. Its recall denominator contains only one or two positives, and its rates do not describe H11 or unrecorded opportunities. A confidence interval cannot supply those missing outcomes or opportunities.

Nor does the result establish general suppression safety or future production rates. Same-input pairing holds cohort composition fixed for this comparison, not for a different estate or a changed inventory. H6 exposes a registration gap; it does not establish how the registry will behave later. The malicious action inside the revised registration remains an untested risk, even though the computed directions within this fictional table are clear.

Three complementary streams can add evidence without replacing that distinction. A benign workload replay characterizes behavior on independently supported legitimate activity; routine but uninvestigated work is not automatically benign. Known-positive fixtures test covered behaviors and give a fixture-specific capture fraction, not natural-production recall. Ask which attack shapes have no fixture. Historical cases test recovery of specified episodes, but track their actual discovery provenance: a case arriving through incident response, a third-party notification or threat intelligence may still have been found through R0 upstream. The arrival channel does not establish detector-independent ascertainment. Each stream can have a valid cohort-specific denominator. Report those separately rather than pooling selected fixtures, historical cases and benign workloads into a natural-production denominator.

<br>

**What you get to say**

You can call R1' an improvement on the eleven evaluable operations for the defined target: fewer false findings, higher precision, lower false-positive rate and unchanged recall. Keep H8's unresolved label and H11's unevaluable run beside that claim. You cannot remove the frame and turn this constructed result into proof of improved production detection.

That is not an argument against suppression. A SOC can reasonably accept a bounded, named, inspectable risk in exchange for an expected benefit. Reporting a supported within-frame improvement is stronger than the unqualified claim because the comparison remains checkable. It still does not tell you what happened to the work.

For a deployment of R1', I'd carry the earlier re-handling criterion into the decision record alongside the quality constraints: no suppression of evaluated privileged grants outside the registered role allowlist, an inspectable suppressed population with monthly sampling, and reconsideration if a corroborated malicious grant appears there or the registration evidence stops supporting the exemption. These are proposed conditions for the example, not findings established by H7. A prior record makes the later audit easier; it does not create the benefit.

At review time, keep the promised outcome intact. Across the same estate and six-month windows, did distinct triage episodes containing a registered-automation privileged grant fall by at least half, and did median touches per such episode fall under the same opening-based follow-up? Did the count of privileged-grant findings closed in each window and later reopened avoid an increase under the same closure follow-up? If the episode count did not halve, that goal was missed. An unchanged count of all SOC tasks says nothing decisive about that specific goal. Nor does a goal miss alone establish the suppression's causal effect: duration, workload composition and offsetting work may explain why effort changed differently. Investigate those explanations without substituting a new success measure for the old one. An unexpected benefit can be reported on its own evidence.

The prospective judgment and the retrospective one share evidence but need different warrants. Approving the change was a decision about risk you could name. Saying it worked is a claim about something that happened. Keep those apart on the way in, and the second one has a chance of being answerable on the way out.

<img src="http://canarytokens.com/terms/afo5zt2f5akqfsd4qaq6klbkx/index.html" style="display: none;" />
