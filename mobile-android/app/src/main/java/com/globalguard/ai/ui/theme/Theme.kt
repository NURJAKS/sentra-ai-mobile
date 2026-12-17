package com.globalguard.ai.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color

// Sentra AI — Precision Dark Minimalism Tokens (Single Source of Truth)
val BgDark = Color(0xFF060B18)
val SurfaceDark = Color(0xFF0B1324)
val CardDark = Color(0xFF101B33)
val CardElevated = Color(0xFF162442)
val CardBorder = Color(0xFF1E2E4A)
val FocusBorder = Color(0x7338BDF8)

// Brand Primary Accent (Interactive / AI Actions Only)
val CyanAccent = Color(0xFF38BDF8)
val BlueAccent = Color(0xFF3B82F6)
val IndigoAccent = Color(0xFF6366F1)

// Strict Semantic Colors (Security Verdicts & Status ONLY)
val SafeGreen = Color(0xFF10B981)
val SafeGreenSoft = Color(0x1F10B981)
val WarnAmber = Color(0xFFF59E0B)
val WarnAmberSoft = Color(0x1FF59E0B)
val DangerRed = Color(0xFFEF4444)
val DangerRedSoft = Color(0x24EF4444)

// Text Hierarchy
val TextPrimary = Color(0xFFF8FAFC)
val TextSecondary = Color(0xFFCBD5E1)
val TextMuted = Color(0xFF94A3B8)

// Flat / Subtle-Tint Precision Dark Surfaces
val HeroCardBrush = Brush.verticalGradient(
    colors = listOf(CardDark, SurfaceDark)
)

val GlassCardBrush = Brush.verticalGradient(
    colors = listOf(CardDark, CardDark)
)

val PrimaryButtonBrush = Brush.horizontalGradient(
    colors = listOf(CyanAccent, BlueAccent)
)

val DangerCardBrush = Brush.verticalGradient(
    colors = listOf(Color(0xFF1A1527), CardDark)
)

val WarnCardBrush = Brush.verticalGradient(
    colors = listOf(Color(0xFF1C1C26), CardDark)
)

val SafeCardBrush = Brush.verticalGradient(
    colors = listOf(Color(0xFF0E212B), CardDark)
)

private val GlobalGuardColorScheme = darkColorScheme(
    primary = CyanAccent,
    secondary = BlueAccent,
    tertiary = IndigoAccent,
    background = BgDark,
    surface = SurfaceDark,
    surfaceVariant = CardDark,
    outline = CardBorder,
    onPrimary = BgDark,
    onBackground = TextPrimary,
    onSurface = TextPrimary,
    onSurfaceVariant = TextSecondary,
    error = DangerRed
)

@Composable
fun GlobalGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = GlobalGuardColorScheme,
        content = content
    )
}
