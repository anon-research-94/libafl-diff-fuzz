# RQ 3.1 Analysis B — paper-grade mixed-effects models in R.
#
# lme4::glmer for the logistic GLMM (B1) and glmmTMB for the count GLMM (B2), with the
# interaction tested by a likelihood-ratio test (anova) and a source-effect attenuation
# check (source ORs with vs without size, NOT formal mediation -- logistic ORs are
# non-collapsible). The spec named negative binomial for B2, but the data are UNDERdispersed
# (within-bug Pearson chi2/df = 0.382 from analyze_rq31.py), so NB is not warranted (it only
# models OVERdispersion): Poisson is primary, NB is fit only to confirm it collapses to
# Poisson, and an ordinal model is the robustness check.
#
# NOTE: R is NOT installed in the dev environment used to produce this repo, so this
# script was NOT executed here. The runnable equivalent that WAS executed is analyze_rq31.py
# (Analysis B): conditional logistic / conditional Poisson stratified by bug. That is an
# ANALOGOUS frequentist approach (it conditions out the per-bug intercept rather than assuming
# a Gaussian random intercept, and drops concordant strata) -- not the identical estimand or
# likelihood as the random-intercept GLMM here. Numbers should agree in direction and roughly
# in magnitude (they did: size OR approx 2.25 both ways). Run this R script for the paper to
# report the subject-specific random-intercept estimates (all 79 bugs) and a true NB / ordinal
# fit for diversity. Compare against the Python conditional results as a robustness check.
#
# Install (once):
#   install.packages(c("lme4", "glmmTMB", "ordinal", "broom.mixed"))
# Run:
#   Rscript diff-fuzzer/patch_analysis/analyze_rq31_B.R

suppressPackageStartupMessages({
  library(lme4)
  library(glmmTMB)
  library(ordinal)
})

.args <- commandArgs(trailingOnly = FALSE)                       # robust script path under Rscript
.script <- sub("^--file=", "", .args[grep("^--file=", .args)])
repo <- normalizePath(file.path(dirname(.script), ".."), mustWork = FALSE)
df <- read.csv(file.path(repo, "rq3_1", "rq31_table.csv"), stringsAsFactors = FALSE)
df$source <- relevel(factor(df$source), ref = "developer")   # developer = reference
df$cve_id <- factor(df$cve_id)
df$log_loc_added   <- log1p(df$loc_added)
df$log_loc_removed <- log1p(df$loc_removed)
df$log_churn       <- log1p(df$loc_added + df$loc_removed)

out <- file.path(repo, "rq3_1", "out")
dir.create(out, showWarnings = FALSE, recursive = TRUE)

or_table <- function(model) {
  # Pull the fixed-effect coefficient table (Estimate, Std.Error, z, Pr(>|z|)) directly from
  # summary() carries the p-values the spec requires and avoids confint() row-name
  # misalignment for glmmTMB. Wald 95% CI = estimate +/- 1.96 * SE.
  co <- summary(model)$coefficients
  if (is.list(co)) co <- co$cond                              # glmmTMB nests under $cond
  est <- co[, 1]
  se <- co[, 2]
  p <- co[, 4]
  data.frame(term = rownames(co), estimate = est, ratio = exp(est),
             ci_lo = exp(est - 1.96 * se), ci_hi = exp(est + 1.96 * se),
             p = p, row.names = NULL)
}

# ---- B1: logistic GLMM, one run per size metric, interaction LRT ----------------
lrt_rows <- list()
for (size in c("log_loc_added", "log_loc_removed", "log_churn")) {
  f_full <- as.formula(sprintf("div_binary ~ %s * source + (1 | cve_id)", size))
  f_red  <- as.formula(sprintf("div_binary ~ %s + source + (1 | cve_id)", size))
  full <- glmer(f_full, data = df, family = binomial,
                control = glmerControl(optimizer = "bobyqa"))
  red  <- glmer(f_red,  data = df, family = binomial,
                control = glmerControl(optimizer = "bobyqa"))
  lrt <- anova(red, full)                                     # interaction LRT (Chisq, Df, p)
  cat(sprintf("\n=== B1 div_binary ~ %s * source + (1|cve_id) ===\n", size))
  print(or_table(red))                                        # ORs from the main-effects model
  cat(sprintf("interaction LRT: chi2=%.3f df=%d p=%.4g\n",
              lrt$Chisq[2], lrt$Df[2], lrt$`Pr(>Chisq)`[2]))
  lrt_rows[[length(lrt_rows) + 1]] <- data.frame(
    outcome = "div_binary",
    model = size,
    chi2 = lrt$Chisq[2],
    df = lrt$Df[2],
    p = lrt$`Pr(>Chisq)`[2]
  )
  write.csv(or_table(red), file.path(out, sprintf("R_B1_%s.csv", size)), row.names = FALSE)
}

# ---- Headline figure: predicted P(divergence) vs size, per source (from the glmer model) ----
suppressPackageStartupMessages(library(ggplot2))
mfig <- glmer(div_binary ~ log_loc_added * source + (1 | cve_id), data = df, family = binomial,
              control = glmerControl(optimizer = "bobyqa"))
grid <- expand.grid(log_loc_added = seq(0, max(df$log_loc_added), length.out = 60),
                    source = levels(df$source))
Xg  <- model.matrix(~ log_loc_added * source, grid)
eta <- as.vector(Xg %*% lme4::fixef(mfig))
se  <- sqrt(diag(Xg %*% as.matrix(vcov(mfig)) %*% t(Xg)))   # population-level (random effect = 0)
grid$p <- plogis(eta)
grid$lo <- plogis(eta - 1.96 * se)
grid$hi <- plogis(eta + 1.96 * se)
gp <- ggplot(grid, aes(log_loc_added, p, color = source, fill = source)) +
  geom_ribbon(aes(ymin = lo, ymax = hi), alpha = 0.15, colour = NA) +
  geom_line(linewidth = 1) +
  labs(x = "log(1 + lines added)", y = "predicted P(divergence)",
       title = "Analysis B — predicted divergence probability vs patch size (lme4 GLMM, 95% CI)") +
  theme_bw(base_size = 12) + theme(legend.title = element_blank())
ggsave(file.path(out, "R_B_predicted_prob.png"), gp, width = 8, height = 5, dpi = 150)
cat("\nwrote R_B_predicted_prob.png\n")

# ---- Source-effect attenuation: source ORs with vs without size (not formal mediation) ----
base <- glmer(div_binary ~ source + (1 | cve_id), data = df, family = binomial,
              control = glmerControl(optimizer = "bobyqa"))
withsz <- glmer(div_binary ~ log_loc_added + source + (1 | cve_id), data = df,
                family = binomial, control = glmerControl(optimizer = "bobyqa"))
cat("\n=== B1 source-effect attenuation (source ORs, adjusted for size, not formal mediation) ===\n")
med <- merge(or_table(base)[, c("term", "ratio")],
             or_table(withsz)[, c("term", "ratio")], by = "term",
             suffixes = c("_source_only", "_with_size"))
print(med)
write.csv(med, file.path(out, "R_B1_mediation.csv"), row.names = FALSE)

# ---- B2: count GLMM. Data are UNDERdispersed (within-bug Pearson chi2/df = 0.382), so
#         Poisson is primary. NB is fit only to confirm it collapses. Ordinal is robustness.
po_full <- glmmTMB(div_diversity ~ log_loc_added * source + (1 | cve_id), data = df, family = poisson)
po_red  <- glmmTMB(div_diversity ~ log_loc_added + source + (1 | cve_id), data = df, family = poisson)
cat("\n=== B2 div_diversity (Poisson GLMM, primary) ===\n")
print(or_table(po_red))
po_lrt <- anova(po_red, po_full)                              # interaction LRT
print(po_lrt)
lrt_rows[[length(lrt_rows) + 1]] <- data.frame(
  outcome = "div_diversity",
  model = "log_loc_added",
  chi2 = po_lrt$Chisq[2],
  df = po_lrt$`Chi Df`[2],
  p = po_lrt$`Pr(>Chisq)`[2]
)
write.csv(do.call(rbind, lrt_rows), file.path(out, "R_B_interaction_lrt.csv"), row.names = FALSE)
write.csv(or_table(po_red), file.path(out, "R_B2_poisson.csv"), row.names = FALSE)

# Confirm NB collapses to Poisson under underdispersion (dispersion param -> boundary / may not fit).
nb_red <- tryCatch(glmmTMB(div_diversity ~ log_loc_added + source + (1 | cve_id),
                           data = df, family = nbinom2),
                   error = function(e) { cat("NB fit failed (expected under underdispersion):",
                                             conditionMessage(e), "\n")
                                         NULL })
if (!is.null(nb_red)) {
  cat("\n=== B2 negative binomial (confirmatory, should ~match Poisson) ===\n")
  print(or_table(nb_red))
}

# Ordinal robustness (div_diversity is bounded 0-3).
ord <- clmm(ordered(div_diversity) ~ log_loc_added + source + (1 | cve_id), data = df)
cat("\n=== B2 ordinal mixed model (robustness) ===\n")
print(summary(ord)$coefficients)

cat("\nNote: within-bug Pearson chi2/df = 0.382 (underdispersed) => NB is not warranted. Expect\n",
    "Poisson, NB (collapsed), and ordinal to agree on the size effect.\n")
