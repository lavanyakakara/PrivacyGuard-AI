document.addEventListener("DOMContentLoaded", () => {
    const navToggle = document.getElementById("nav-toggle");
    const primaryNav = document.getElementById("primary-nav");
    const navLinks = primaryNav ? primaryNav.querySelectorAll("a") : [];

    const privacyForm = document.getElementById("privacy-form");
    const privacyInput = document.getElementById("privacy-input");
    const inputMetrics = document.getElementById("input-metrics");
    const clearBtn = document.getElementById("clear-btn");
    const analyzeBtn = document.getElementById("analyze-btn");
    const analyzeLabel = analyzeBtn ? analyzeBtn.querySelector(".btn-label") : null;
    const analysisStatus = document.getElementById("analysis-status");

    // Overall & Individual Dashboard Elements
    const analysisDashboard = document.getElementById("analysis-dashboard");
    const riskLevelBadge = document.getElementById("risk-level-badge");
    const riskScoreValue = document.getElementById("risk-score-value");
    const riskScoreBar = document.getElementById("risk-score-bar");
    const scoreEquationPill = document.getElementById("score-equation-pill");

    const metricIndividualScore = document.getElementById("metric-individual-score");
    const metricIndividualLevel = document.getElementById("metric-individual-level");
    const metricContextualScore = document.getElementById("metric-contextual-score");
    const metricContextualLevel = document.getElementById("metric-contextual-level");
    const metricTotal = document.getElementById("metric-total");
    const metricCategories = document.getElementById("metric-categories");
    const metricHigh = document.getElementById("metric-high");
    const metricMedium = document.getElementById("metric-medium");

    const findingsCountLabel = document.getElementById("findings-count-label");
    const findingsList = document.getElementById("findings-list");
    const individualBreakdownTotal = document.getElementById("individual-breakdown-total");
    const scoreAuditSummary = document.getElementById("score-audit-summary");
    const scoreBreakdownList = document.getElementById("score-breakdown-list");

    // Contextual Risk Analysis Elements
    const contextualScoreBadge = document.getElementById("contextual-score-badge");
    const combinationsList = document.getElementById("combinations-list");
    const contextualRisksList = document.getElementById("contextual-risks-list");

    // Privacy-Safe Rewrite & Before/After Comparison Elements
    const rewriteCountBadge = document.getElementById("rewrite-count-badge");
    const rewriteBeforeBox = document.getElementById("rewrite-before-box");
    const rewriteAfterBox = document.getElementById("rewrite-after-box");
    const copyPreviewBtn = document.getElementById("copy-preview-btn");

    // Smart Recommendations & Methodology Elements
    const recSummaryPills = document.getElementById("rec-summary-pills");
    const recommendationsList = document.getElementById("recommendations-list");
    const methodologyFormula = document.getElementById("methodology-formula");
    const methodologyIndividualRules = document.getElementById("methodology-individual-rules");
    const methodologyContextualRules = document.getElementById("methodology-contextual-rules");
    const methodologyLimitations = document.getElementById("methodology-limitations");

    let currentSafeText = "";

    /* ----------------------------------------------------------------------
       Responsive Mobile Navigation
       ---------------------------------------------------------------------- */
    const setMenuOpen = (isOpen) => {
        if (!navToggle || !primaryNav) return;
        primaryNav.classList.toggle("is-open", isOpen);
        navToggle.setAttribute("aria-expanded", String(isOpen));
    };

    if (navToggle && primaryNav) {
        navToggle.addEventListener("click", () => {
            const isCurrentlyOpen = primaryNav.classList.contains("is-open");
            setMenuOpen(!isCurrentlyOpen);
        });

        navLinks.forEach((link) => {
            link.addEventListener("click", () => setMenuOpen(false));
        });

        document.addEventListener("keydown", (event) => {
            if (event.key === "Escape" && primaryNav.classList.contains("is-open")) {
                setMenuOpen(false);
                navToggle.focus();
            }
        });
    }

    /* ----------------------------------------------------------------------
       Live Input Metrics & Status Helpers
       ---------------------------------------------------------------------- */
    const updateMetrics = () => {
        if (!privacyInput || !inputMetrics || !clearBtn) return;
        const value = privacyInput.value;
        const charCount = value.length;
        const trimmed = value.trim();
        const wordCount = trimmed ? trimmed.split(/\s+/).length : 0;

        const charLabel = charCount === 1 ? "character" : "characters";
        const wordLabel = wordCount === 1 ? "word" : "words";
        inputMetrics.textContent = `${charCount} ${charLabel} · ${wordCount} ${wordLabel}`;
        clearBtn.disabled = charCount === 0;
    };

    const showStatus = (variant, title, message) => {
        if (!analysisStatus) return;
        analysisStatus.className = `analysis-status is-${variant}`;
        analysisStatus.replaceChildren();

        const titleEl = document.createElement("span");
        titleEl.className = "analysis-status-title";
        titleEl.textContent = title;

        const msgEl = document.createElement("span");
        msgEl.textContent = message;

        analysisStatus.append(titleEl, msgEl);
        analysisStatus.hidden = false;
    };

    const hideStatus = () => {
        if (!analysisStatus) return;
        analysisStatus.hidden = true;
        analysisStatus.replaceChildren();
    };

    const hideDashboard = () => {
        if (!analysisDashboard) return;
        analysisDashboard.hidden = true;
        currentSafeText = "";
    };

    const setLoading = (isLoading) => {
        if (!analyzeBtn || !analyzeLabel) return;
        analyzeBtn.disabled = isLoading;
        analyzeLabel.textContent = isLoading ? "Analyzing..." : "Analyze Privacy";
    };

    /* ----------------------------------------------------------------------
       Dashboard Rendering (XSS-safe DOM creation)
       ---------------------------------------------------------------------- */
    const severityClass = (severity) => {
        const normalized = String(severity || "").toLowerCase();
        if (normalized === "high") return "sev-high";
        if (normalized === "medium") return "sev-medium";
        return "sev-low";
    };

    const priorityClass = (priority) => {
        const normalized = String(priority || "").toLowerCase();
        if (normalized === "immediate") return "prio-immediate";
        if (normalized === "recommended") return "prio-recommended";
        return "prio-optional";
    };

    const riskLevelClass = (level) => {
        const normalized = String(level || "minimal").toLowerCase();
        return `level-${normalized}`;
    };

    const renderFindings = (findings) => {
        if (!findingsList || !findingsCountLabel) return;
        findingsList.replaceChildren();

        const count = findings.length;
        findingsCountLabel.textContent = `${count} ${count === 1 ? "item" : "items"}`;

        if (count === 0) {
            const emptyBox = document.createElement("div");
            emptyBox.className = "empty-findings";
            emptyBox.textContent =
                "No email addresses, Indian mobile numbers, potential dates of birth, or address patterns were detected.";
            findingsList.appendChild(emptyBox);
            return;
        }

        findings.forEach((item) => {
            const card = document.createElement("div");
            card.className = "finding-item";

            const top = document.createElement("div");
            top.className = "finding-item-top";

            const labelWrap = document.createElement("div");
            const typeEl = document.createElement("span");
            typeEl.className = "finding-type";
            typeEl.textContent = item.label || item.type;

            const categoryEl = document.createElement("span");
            categoryEl.className = "finding-category";
            categoryEl.textContent = item.category || "";

            labelWrap.append(typeEl, categoryEl);

            const sevBadge = document.createElement("span");
            sevBadge.className = `severity-badge ${severityClass(item.severity)}`;
            sevBadge.textContent = `${item.severity || "Low"} Severity`;

            top.append(labelWrap, sevBadge);

            const snippetRow = document.createElement("div");
            snippetRow.className = "finding-snippet-row";

            const snippet = document.createElement("code");
            snippet.className = "finding-snippet";
            snippet.textContent = item.matched_text || "";

            const arrow = document.createElement("span");
            arrow.className = "finding-arrow";
            arrow.textContent = "→";

            const token = document.createElement("code");
            token.className = "finding-token";
            token.textContent = item.masked_token || "[REDACTED]";

            snippetRow.append(snippet, arrow, token);

            const note = document.createElement("p");
            note.className = "finding-note";
            note.textContent = item.context_note || "";

            card.append(top, snippetRow, note);
            findingsList.appendChild(card);
        });
    };

    const renderBreakdownAudit = (individualBreakdown, contextualBreakdown, audit, indScore, ctxScore, overallScore) => {
        if (!scoreBreakdownList) return;
        scoreBreakdownList.replaceChildren();

        if (individualBreakdownTotal) {
            individualBreakdownTotal.textContent = `Audit: ${overallScore} / 100`;
        }

        if (scoreAuditSummary) {
            if (audit && audit.equation_text) {
                scoreAuditSummary.textContent = `Formula Check: ${audit.equation_text}`;
            } else {
                scoreAuditSummary.textContent = `Formula Check: Individual (${indScore}) + Contextual (${ctxScore}) = ${overallScore} / 100`;
            }
        }

        const hasIndividual = individualBreakdown && individualBreakdown.length > 0;
        const hasContextual = contextualBreakdown && contextualBreakdown.length > 0;

        if (!hasIndividual && !hasContextual) {
            const item = document.createElement("li");
            item.className = "breakdown-item";

            const left = document.createElement("div");
            const label = document.createElement("span");
            label.className = "breakdown-label";
            label.textContent = "Baseline Score";
            const reason = document.createElement("span");
            reason.className = "breakdown-reason";
            reason.textContent = "Zero individual PII findings or contextual risks matched.";
            left.append(label, reason);

            const pts = document.createElement("span");
            pts.className = "breakdown-points";
            pts.textContent = "0 pts";

            item.append(left, pts);
            scoreBreakdownList.appendChild(item);
            return;
        }

        const appendEntry = (scopeLabel, entry) => {
            const item = document.createElement("li");
            item.className = "breakdown-item";

            const left = document.createElement("div");
            const label = document.createElement("span");
            label.className = "breakdown-label";
            label.textContent = `${scopeLabel}: ${entry.label || "Scoring Factor"}`;

            const reason = document.createElement("span");
            reason.className = "breakdown-reason";
            reason.textContent = entry.reason || "";
            left.append(label, reason);

            const pts = document.createElement("span");
            pts.className = "breakdown-points";
            pts.textContent = `+${entry.points} pts`;

            item.append(left, pts);
            scoreBreakdownList.appendChild(item);
        };

        (individualBreakdown || []).forEach((entry) => appendEntry("Individual", entry));
        (contextualBreakdown || []).forEach((entry) => appendEntry("Contextual", entry));

        if (audit && (audit.individual_clamped || audit.overall_clamped)) {
            const capItem = document.createElement("li");
            capItem.className = "breakdown-item";

            const left = document.createElement("div");
            const label = document.createElement("span");
            label.className = "breakdown-label";
            label.textContent = "0–100 Scale Cap Applied";
            const reason = document.createElement("span");
            reason.className = "breakdown-reason";
            reason.textContent = `Raw total (${audit.combined_raw_points} pts) is clamped at the maximum 100 risk ceiling.`;
            left.append(label, reason);

            const pts = document.createElement("span");
            pts.className = "breakdown-points";
            pts.textContent = `=${overallScore}`;

            capItem.append(left, pts);
            scoreBreakdownList.appendChild(capItem);
        }
    };

    const renderContextualSection = (contextual) => {
        if (!contextual) return;

        const cScore = Number(contextual.score ?? 0);
        const cLevel = contextual.level || "Minimal";
        const cLevelCls = riskLevelClass(cLevel);

        if (contextualScoreBadge) {
            contextualScoreBadge.textContent = `+${cScore} pts · ${cLevel}`;
            contextualScoreBadge.className = `risk-pill ${cLevelCls}`;
        }

        if (combinationsList) {
            combinationsList.replaceChildren();
            const combinations = contextual.combinations_detected || [];
            if (combinations.length === 0) {
                const empty = document.createElement("div");
                empty.className = "contextual-empty";
                empty.textContent =
                    "No multi-attribute combinations detected across distinct personal data types.";
                combinationsList.appendChild(empty);
            } else {
                combinations.forEach((combo) => {
                    const card = document.createElement("div");
                    card.className = "combination-card";

                    const name = document.createElement("span");
                    name.className = "combination-name";
                    name.textContent = combo.name || "Data Combination";

                    const tags = document.createElement("div");
                    tags.className = "combination-tags";
                    (combo.types || []).forEach((t) => {
                        const tag = document.createElement("span");
                        tag.className = "combination-tag";
                        tag.textContent = t;
                        tags.appendChild(tag);
                    });

                    const impact = document.createElement("p");
                    impact.className = "combination-impact";
                    impact.textContent = combo.impact || "";

                    card.append(name, tags, impact);
                    combinationsList.appendChild(card);
                });
            }
        }

        if (contextualRisksList) {
            contextualRisksList.replaceChildren();
            const risks = contextual.risks || [];
            if (risks.length === 0) {
                const empty = document.createElement("div");
                empty.className = "contextual-empty";
                empty.textContent =
                    "No identity profiling, unwanted contact, or targeted phishing amplification patterns were triggered by the submitted text.";
                contextualRisksList.appendChild(empty);
            } else {
                risks.forEach((risk) => {
                    const card = document.createElement("article");
                    card.className = "contextual-risk-card";

                    const head = document.createElement("div");
                    head.className = "contextual-risk-head";

                    const title = document.createElement("span");
                    title.className = "contextual-risk-title";
                    title.textContent = risk.title || "Contextual Risk";

                    const badges = document.createElement("div");
                    badges.className = "contextual-risk-badges";

                    const sev = document.createElement("span");
                    sev.className = `severity-badge ${severityClass(risk.severity)}`;
                    sev.textContent = `${risk.severity || "Low"} Severity`;

                    const pts = document.createElement("span");
                    pts.className = "breakdown-points";
                    pts.textContent = `+${risk.points ?? 0} pts`;

                    badges.append(sev, pts);
                    head.append(title, badges);

                    const explanation = document.createElement("p");
                    explanation.className = "contextual-risk-explanation";
                    explanation.textContent = risk.explanation || "";

                    const evidenceLabel = document.createElement("span");
                    evidenceLabel.className = "evidence-label";
                    evidenceLabel.textContent = "Evidence";

                    const evidenceList = document.createElement("ul");
                    evidenceList.className = "evidence-list";
                    (risk.evidence || []).forEach((ev) => {
                        const li = document.createElement("li");
                        li.textContent = ev;
                        evidenceList.appendChild(li);
                    });

                    card.append(head, explanation, evidenceLabel, evidenceList);
                    contextualRisksList.appendChild(card);
                });
            }
        }
    };

    const renderSafeRewrite = (safeRewrite, fallbackMasked) => {
        const rewrite = safeRewrite || {};
        currentSafeText = rewrite.safe_text ?? fallbackMasked ?? "";
        const replacementCount = Number(rewrite.replacement_count ?? 0);

        if (rewriteCountBadge) {
            rewriteCountBadge.textContent =
                replacementCount === 0
                    ? "No sensitive items needed rewriting · Meaning preserved"
                    : `${replacementCount} sensitive ${replacementCount === 1 ? "item" : "items"} rewritten locally · Meaning preserved`;
        }

        if (rewriteBeforeBox) {
            rewriteBeforeBox.replaceChildren();
            const beforeSegs = rewrite.before_segments || [];
            if (beforeSegs.length === 0) {
                rewriteBeforeBox.textContent = privacyInput ? privacyInput.value : "";
            } else {
                beforeSegs.forEach((seg) => {
                    if (seg.kind === "highlight") {
                        const mark = document.createElement("mark");
                        mark.className = `hl-exposure ${severityClass(seg.severity)}`;
                        mark.textContent = seg.text || "";
                        mark.title = `${seg.label || seg.type} (${seg.severity || "Medium"})`;
                        rewriteBeforeBox.appendChild(mark);
                    } else {
                        rewriteBeforeBox.appendChild(document.createTextNode(seg.text || ""));
                    }
                });
            }
        }

        if (rewriteAfterBox) {
            rewriteAfterBox.replaceChildren();
            const afterSegs = rewrite.after_segments || [];
            if (afterSegs.length === 0) {
                rewriteAfterBox.textContent = currentSafeText;
            } else {
                afterSegs.forEach((seg) => {
                    if (seg.kind === "masked") {
                        const mark = document.createElement("mark");
                        mark.className = "hl-safe";
                        mark.textContent = seg.text || "";
                        mark.title = `Masked ${seg.label || seg.type}`;
                        rewriteAfterBox.appendChild(mark);
                    } else {
                        rewriteAfterBox.appendChild(document.createTextNode(seg.text || ""));
                    }
                });
            }
        }

        if (copyPreviewBtn) {
            copyPreviewBtn.textContent = "Copy Safe Text";
            copyPreviewBtn.disabled = currentSafeText.length === 0;
        }
    };

    const renderRecommendations = (recommendations, summary) => {
        if (recSummaryPills) {
            recSummaryPills.replaceChildren();
            if (summary) {
                const counts = [
                    { label: "Immediate", count: summary.immediate || 0, cls: "prio-immediate" },
                    { label: "Recommended", count: summary.recommended || 0, cls: "prio-recommended" },
                    { label: "Optional", count: summary.optional || 0, cls: "prio-optional" },
                ];
                counts.forEach((c) => {
                    if (c.count > 0) {
                        const pill = document.createElement("span");
                        pill.className = `priority-badge ${c.cls}`;
                        pill.textContent = `${c.count} ${c.label}`;
                        recSummaryPills.appendChild(pill);
                    }
                });
            }
        }

        if (!recommendationsList) return;
        recommendationsList.replaceChildren();

        (recommendations || []).forEach((rec) => {
            const li = document.createElement("li");
            li.className = "recommendation-item";

            const head = document.createElement("div");
            head.className = "recommendation-head";

            const title = document.createElement("span");
            title.className = "recommendation-title";
            title.textContent = rec.title || "Recommendation";

            const meta = document.createElement("div");
            meta.className = "rec-meta";

            if (rec.category) {
                const cat = document.createElement("span");
                cat.className = "rec-category";
                cat.textContent = rec.category;
                meta.appendChild(cat);
            }

            const priorityLabel = rec.priority || "Optional";
            const badge = document.createElement("span");
            badge.className = `priority-badge ${priorityClass(priorityLabel)}`;
            badge.textContent = priorityLabel;
            meta.appendChild(badge);

            head.append(title, meta);

            const detail = document.createElement("p");
            detail.className = "recommendation-detail";
            detail.textContent = rec.detail || "";

            li.append(head, detail);

            if (Array.isArray(rec.affected_items) && rec.affected_items.length > 0) {
                const affectedWrap = document.createElement("div");
                affectedWrap.className = "rec-affected-list";
                rec.affected_items.forEach((snippet) => {
                    const chip = document.createElement("code");
                    chip.className = "rec-affected-chip";
                    chip.textContent = snippet;
                    affectedWrap.appendChild(chip);
                });
                li.appendChild(affectedWrap);
            }

            recommendationsList.appendChild(li);
        });
    };

    const renderMethodology = (methodology) => {
        if (!methodology) return;
        if (methodologyFormula) {
            methodologyFormula.textContent = methodology.formula || "";
        }
        if (methodologyIndividualRules) {
            methodologyIndividualRules.textContent = `Individual Scoring: ${methodology.individual_rules || ""}`;
        }
        if (methodologyContextualRules) {
            methodologyContextualRules.textContent = `Contextual Scoring: ${methodology.contextual_rules || ""}`;
        }
        if (methodologyLimitations) {
            methodologyLimitations.replaceChildren();
            (methodology.limitations || []).forEach((lim) => {
                const li = document.createElement("li");
                li.textContent = lim;
                methodologyLimitations.appendChild(li);
            });
        }
    };

    const renderDashboard = (data) => {
        if (!analysisDashboard) return;

        const overall = data.overall_risk || {};
        const individual = data.individual_risk || {};
        const contextual = data.contextual_risk || {};
        const summary = data.summary || {};

        const score = Number(overall.score ?? data.risk_score ?? 0);
        const level = overall.level || data.risk_level || "Minimal";
        const levelCls = riskLevelClass(level);

        const indScore = Number(individual.score ?? 0);
        const indLevel = individual.level || "Minimal";
        const ctxScore = Number(contextual.score ?? 0);
        const ctxLevel = contextual.level || "Minimal";

        if (riskScoreValue) riskScoreValue.textContent = String(score);
        if (riskLevelBadge) {
            riskLevelBadge.textContent = level;
            riskLevelBadge.className = `risk-pill ${levelCls}`;
        }
        if (riskScoreBar) {
            riskScoreBar.style.width = `${Math.max(0, Math.min(100, score))}%`;
            riskScoreBar.className = `score-bar-fill ${levelCls}`;
        }
        if (scoreEquationPill) {
            const clampedNote = overall.clamped ? " (capped at 100)" : "";
            scoreEquationPill.textContent =
                `Individual (${indScore}) + Contextual (${ctxScore}) = ${score} / 100${clampedNote}`;
        }

        if (metricIndividualScore) metricIndividualScore.textContent = String(indScore);
        if (metricIndividualLevel) metricIndividualLevel.textContent = `${indLevel} (0–100)`;
        if (metricContextualScore) metricContextualScore.textContent = `+${ctxScore}`;
        if (metricContextualLevel) metricContextualLevel.textContent = `${ctxLevel} (0–40)`;

        const catCount = Number(summary.unique_types ?? 0);
        if (metricTotal) metricTotal.textContent = String(summary.total_findings ?? 0);
        if (metricCategories) {
            metricCategories.textContent = `${catCount} ${catCount === 1 ? "category" : "categories"}`;
        }
        if (metricHigh) metricHigh.textContent = String(summary.high_severity_count ?? 0);
        if (metricMedium) {
            metricMedium.textContent = `${summary.medium_severity_count ?? 0} medium`;
        }

        renderFindings(data.findings || []);
        renderBreakdownAudit(
            individual.breakdown || data.score_breakdown || [],
            contextual.breakdown || [],
            overall.audit || null,
            indScore,
            ctxScore,
            score
        );
        renderContextualSection(contextual);
        renderSafeRewrite(data.safe_rewrite, data.masked_preview);
        renderRecommendations(data.recommendations || [], data.recommendation_summary);
        renderMethodology(data.methodology);

        analysisDashboard.hidden = false;
    };

    /* ----------------------------------------------------------------------
       Form Submission & Interactions
       ---------------------------------------------------------------------- */
    if (privacyInput) {
        privacyInput.addEventListener("input", () => {
            updateMetrics();
            if (analysisStatus && !analysisStatus.hidden) {
                hideStatus();
            }
        });

        privacyInput.addEventListener("keydown", (event) => {
            if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
                event.preventDefault();
                privacyForm?.requestSubmit();
            }
        });
    }

    if (clearBtn && privacyInput) {
        clearBtn.addEventListener("click", () => {
            privacyInput.value = "";
            updateMetrics();
            hideStatus();
            hideDashboard();
            privacyInput.focus();
        });
    }

    if (copyPreviewBtn) {
        copyPreviewBtn.addEventListener("click", async () => {
            if (!currentSafeText) return;
            try {
                await navigator.clipboard.writeText(currentSafeText);
                copyPreviewBtn.textContent = "Copied Safe Text!";
                setTimeout(() => {
                    copyPreviewBtn.textContent = "Copy Safe Text";
                }, 1800);
            } catch {
                showStatus(
                    "error",
                    "Clipboard Unavailable",
                    "Could not copy automatically. Select and copy the rewritten text manually."
                );
            }
        });
    }

    const parseJsonSafe = async (response) => {
        const rawBody = await response.text();
        if (!rawBody) return null;
        try {
            return JSON.parse(rawBody);
        } catch {
            return null;
        }
    };

    const requestAnalysis = async (rawText) => {
        const endpoints =
            window.location.protocol === "file:"
                ? ["http://127.0.0.1:5000/analyze"]
                : window.location.port && window.location.port !== "5000"
                    ? ["/analyze", "http://127.0.0.1:5000/analyze"]
                    : ["/analyze"];

        let lastNetworkError = null;

        for (let i = 0; i < endpoints.length; i += 1) {
            const url = endpoints[i];
            try {
                const response = await fetch(url, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json",
                    },
                    body: JSON.stringify({ text: rawText }),
                });

                const data = await parseJsonSafe(response);

                // If running behind a non-Flask static server that returns 404/405 HTML,
                // try the default Flask origin before failing.
                if (
                    (response.status === 404 || response.status === 405) &&
                    !data &&
                    i < endpoints.length - 1
                ) {
                    continue;
                }

                return { response, data };
            } catch (err) {
                lastNetworkError = err;
            }
        }

        throw lastNetworkError || new Error("Network request failed");
    };

    if (privacyForm && privacyInput) {
        privacyForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const rawText = privacyInput.value;

            if (!rawText || !rawText.trim()) {
                hideDashboard();
                showStatus(
                    "error",
                    "Input Required",
                    "Please enter or paste text into the inspection console before analyzing."
                );
                privacyInput.focus();
                return;
            }

            setLoading(true);
            hideStatus();

            let response;
            let data;
            try {
                ({ response, data } = await requestAnalysis(rawText));
            } catch {
                hideDashboard();
                showStatus(
                    "error",
                    "Connection Error",
                    "Could not reach the PrivacyGuard AI server at /analyze. Ensure Flask is running (`python app.py` on port 5000)."
                );
                setLoading(false);
                return;
            }

            if (!response.ok) {
                hideDashboard();
                const errorTitle =
                    response.status >= 500
                        ? `Server Error (${response.status})`
                        : "Invalid Input";
                const errorMessage =
                    (data && data.message) ||
                    `The server returned HTTP ${response.status} without a valid JSON error payload.`;
                showStatus("error", errorTitle, errorMessage);
                setLoading(false);
                return;
            }

            if (!data || typeof data !== "object") {
                hideDashboard();
                showStatus(
                    "error",
                    "Invalid Server Response",
                    "Received an unexpected non-JSON response from /analyze."
                );
                setLoading(false);
                return;
            }

            try {
                renderDashboard(data);
            } catch (renderErr) {
                hideDashboard();
                showStatus(
                    "error",
                    "Display Error",
                    `Analysis succeeded, but rendering the dashboard failed: ${renderErr?.message || "Unexpected UI error"}.`
                );
            } finally {
                setLoading(false);
            }
        });
    }

    updateMetrics();
});
