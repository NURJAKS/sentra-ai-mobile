package com.globalguard.ai.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Badge
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.CreditCard
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.globalguard.ai.R
import com.globalguard.ai.data.FormsDetectedDto
import com.globalguard.ai.ui.theme.BgDark
import com.globalguard.ai.ui.theme.CardBorder
import com.globalguard.ai.ui.theme.CyanAccent
import com.globalguard.ai.ui.theme.DangerCardBrush
import com.globalguard.ai.ui.theme.DangerRed
import com.globalguard.ai.ui.theme.GlassCardBrush
import com.globalguard.ai.ui.theme.SafeCardBrush
import com.globalguard.ai.ui.theme.SafeGreen
import com.globalguard.ai.ui.theme.TextMuted
import com.globalguard.ai.ui.theme.TextPrimary
import com.globalguard.ai.ui.theme.TextSecondary
import com.globalguard.ai.ui.theme.WarnAmber
import com.globalguard.ai.ui.theme.WarnCardBrush

@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    brush: Brush = GlassCardBrush,
    borderColor: Color = CardBorder,
    cornerRadius: Dp = 14.dp,
    content: @Composable () -> Unit
) {
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(cornerRadius))
            .background(brush)
            .border(1.dp, borderColor, RoundedCornerShape(cornerRadius))
    ) {
        content()
    }
}

@Composable
fun PulsingShieldEmblem(
    active: Boolean,
    size: Dp = 62.dp
) {
    val accent = if (active) SafeGreen else CyanAccent
    val infinite = rememberInfiniteTransition(label = "shield_pulse")
    val pulseScale by infinite.animateFloat(
        initialValue = 0.90f,
        targetValue = 1.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(1900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_scale"
    )
    val pulseAlpha by infinite.animateFloat(
        initialValue = 0.24f,
        targetValue = 0.08f,
        animationSpec = infiniteRepeatable(
            animation = tween(1900, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_alpha"
    )

    Box(
        modifier = Modifier.size(size),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val radius = (this.size.minDimension / 2f) * pulseScale
            drawCircle(
                color = accent.copy(alpha = pulseAlpha),
                radius = radius
            )
            drawCircle(
                color = accent.copy(alpha = 0.14f),
                radius = this.size.minDimension * 0.40f
            )
        }
        Box(
            modifier = Modifier
                .size(size * 0.74f)
                .clip(CircleShape)
                .background(BgDark)
                .border(1.dp, accent.copy(alpha = 0.7f), CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(id = R.drawable.ic_sentra_logo),
                contentDescription = "Sentra AI",
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .size(size * 0.74f)
                    .clip(CircleShape)
            )
        }
    }
}

@Composable
fun RiskScoreRing(
    riskPercent: Int,
    accentColor: Color,
    size: Dp = 64.dp,
    strokeWidth: Dp = 5.dp
) {
    var target by remember { mutableFloatStateOf(0f) }
    LaunchedEffect(riskPercent) {
        target = (riskPercent.coerceIn(0, 100) / 100f)
    }
    val animatedProgress by animateFloatAsState(
        targetValue = target,
        animationSpec = tween(durationMillis = 600, easing = FastOutSlowInEasing),
        label = "risk_ring"
    )

    Box(modifier = Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(size)) {
            val stroke = strokeWidth.toPx()
            val arcSize = Size(this.size.width - stroke, this.size.height - stroke)
            val topLeft = Offset(stroke / 2f, stroke / 2f)
            drawArc(
                color = CardBorder,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
            val sweep = maxOf(animatedProgress * 360f, 12f)
            drawArc(
                color = accentColor,
                startAngle = -90f,
                sweepAngle = sweep,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = stroke, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = "$riskPercent%",
                color = TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp
            )
            Text(
                text = "риск",
                color = TextMuted,
                fontSize = 9.sp
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DetectedFormsRow(forms: FormsDetectedDto, isSafe: Boolean) {
    val badges = buildList {
        if (forms.hasCardField) add(Icons.Outlined.CreditCard to "Карта / CVV")
        if (forms.hasPasswordField) add(Icons.Outlined.Key to "Пароль")
        if (forms.hasOtpSmsField) add(Icons.Outlined.Sms to "SMS / OTP")
        if (forms.hasIdentityField) add(Icons.Outlined.Badge to "ИИН / Документ")
    }
    if (badges.isEmpty()) return
    val badgeColor = if (isSafe) CyanAccent else WarnAmber
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        badges.forEach { (icon, label) ->
            Row(
                modifier = Modifier
                    .clip(CircleShape)
                    .background(badgeColor.copy(alpha = 0.12f))
                    .border(1.dp, badgeColor.copy(alpha = 0.35f), CircleShape)
                    .padding(horizontal = 9.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = badgeColor,
                    modifier = Modifier.size(13.dp)
                )
                Text(
                    text = label,
                    color = badgeColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

@Composable
fun StatusPillBadge(
    text: String,
    color: Color,
    icon: ImageVector? = null
) {
    Row(
        modifier = Modifier
            .clip(CircleShape)
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.38f), CircleShape)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        if (icon != null) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(13.dp)
            )
        }
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
fun UnifiedVerdictCard(
    actionOrVerdict: String,
    badgeLabel: String,
    riskPercent: Int,
    targetTitle: String,
    explanation: String,
    signals: List<String>,
    technicalProof: List<Pair<String, String>>,
    formsDetected: FormsDetectedDto? = null,
    extractedLinks: List<String> = emptyList(),
    footerContent: (@Composable () -> Unit)? = null
) {
    val accent = verdictAccentColor(actionOrVerdict)
    val level = verdictLevel(actionOrVerdict)
    val brush = when (level) {
        "danger" -> DangerCardBrush
        "warn" -> WarnCardBrush
        else -> SafeCardBrush
    }
    val icon = when (level) {
        "danger" -> Icons.Outlined.GppBad
        "warn" -> Icons.Outlined.WarningAmber
        else -> Icons.Outlined.CheckCircle
    }
    var proofExpanded by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(brush)
            .border(1.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
            .padding(16.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            // Header Row: Status Pill + Title + Risk Score Ring
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    StatusPillBadge(text = badgeLabel, color = accent, icon = icon)
                    Spacer(modifier = Modifier.height(7.dp))
                    Text(
                        text = targetTitle,
                        color = TextPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp
                    )
                }
                RiskScoreRing(
                    riskPercent = riskPercent,
                    accentColor = accent,
                    size = 62.dp,
                    strokeWidth = 5.dp
                )
            }

            HorizontalDivider(color = CardBorder, thickness = 1.dp)

            // Body: Plain-language AI verdict
            Text(
                text = explanation,
                color = TextPrimary,
                fontSize = 13.5.sp,
                lineHeight = 20.sp
            )

            // Forms detected chips if applicable
            if (formsDetected != null) {
                DetectedFormsRow(forms = formsDetected, isSafe = level == "safe")
            }

            // Bulleted key signals
            if (signals.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    signals.take(5).forEach { signal ->
                        Text(
                            text = "• $signal",
                            color = TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 17.sp
                        )
                    }
                }
            }

            // Collapsible Technical Proof
            if (technicalProof.isNotEmpty() || extractedLinks.isNotEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgDark)
                        .border(1.dp, CardBorder, RoundedCornerShape(10.dp))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { proofExpanded = !proofExpanded }
                            .padding(horizontal = 12.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Технические детали проверки",
                            color = TextMuted,
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Icon(
                            imageVector = if (proofExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = null,
                            tint = TextMuted,
                            modifier = Modifier.size(16.dp)
                        )
                    }

                    AnimatedVisibility(visible = proofExpanded) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(5.dp)
                        ) {
                            HorizontalDivider(color = CardBorder, thickness = 1.dp)
                            Spacer(modifier = Modifier.height(2.dp))
                            technicalProof.forEach { (k, v) ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = k,
                                        color = TextMuted,
                                        fontSize = 11.sp
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = v,
                                        color = TextSecondary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                            if (extractedLinks.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = "Извлечённые ссылки (${extractedLinks.size}):",
                                    color = WarnAmber,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                extractedLinks.take(4).forEach { u ->
                                    Text(
                                        text = u.take(68),
                                        color = WarnAmber,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.5.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (footerContent != null) {
                footerContent()
            }
        }
    }
}

fun verdictLevel(actionOrVerdict: String): String {
    return when (actionOrVerdict.lowercase()) {
        "block", "scam", "опасно" -> "danger"
        "warn", "suspicious", "подозрительно" -> "warn"
        else -> "safe"
    }
}

fun verdictAccentColor(actionOrVerdict: String): Color {
    return when (verdictLevel(actionOrVerdict)) {
        "danger" -> DangerRed
        "warn" -> WarnAmber
        else -> SafeGreen
    }
}
