package org.nchebe.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val Teal = Color(0xFF3DDBB0)
val Amber = Color(0xFFF2B440)
val Coral = Color(0xFFF07167)
val Ink = Color(0xFF0E1316)
val Panel = Color(0xFF161D21)
val Muted = Color(0xFF8A979E)

private val colors = darkColorScheme(
    primary = Teal,
    onPrimary = Ink,
    secondary = Amber,
    error = Coral,
    background = Ink,
    onBackground = Color(0xFFE8EEF0),
    surface = Panel,
    onSurface = Color(0xFFE8EEF0),
    surfaceVariant = Color(0xFF1E272C),
    onSurfaceVariant = Muted,
)

@Composable
fun NchebeTheme(content: @Composable () -> Unit) = MaterialTheme(colorScheme = colors, content = content)
