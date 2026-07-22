package com.example.mdocverifier.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airbnb.lottie.compose.LottieAnimation
import com.airbnb.lottie.compose.LottieCompositionSpec
import com.airbnb.lottie.compose.rememberLottieComposition
import com.example.mdocverifier.R

/** Aadhaar design system for the verifier, matched to the UIDAI Pehchaan app. */
object Aadhaar {
    val Navy = Color(0xFF083459)
    val NavyDark = Color(0xFF010F2A)
    val Bg = Color(0xFFFAF4EE)
    val BgWarm = Color(0xFFFEF6EE)
    val Surface = Color(0xFFFFFFFF)
    val Ink = Color(0xFF23313C)
    val Muted = Color(0xFF757575)
    val Line = Color(0xFFE6E2DE)
    val Success = Color(0xFF2EAE7D)
    val Green = Success
    val GreenSoft = Color(0xFFE7F6EC)
    val Red = Color(0xFFDA251D)
    val Saffron = Color(0xFFFDB913)
    val SaffronSoft = Color(0xFFFFF1E6)
}

val Manrope = FontFamily(
    Font(R.font.manrope_light, FontWeight.Light),
    Font(R.font.manrope_regular, FontWeight.Normal),
    Font(R.font.manrope_medium, FontWeight.Medium),
    Font(R.font.manrope_semibold, FontWeight.SemiBold),
    Font(R.font.manrope_bold, FontWeight.Bold)
)

@Composable
fun AadhaarTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = Aadhaar.Navy, onPrimary = Color.White,
            secondary = Aadhaar.Saffron, onSecondary = Aadhaar.NavyDark,
            tertiary = Aadhaar.Success,
            background = Aadhaar.Bg, onBackground = Aadhaar.Ink,
            surface = Aadhaar.Surface, onSurface = Aadhaar.Ink,
            surfaceVariant = Aadhaar.BgWarm, error = Aadhaar.Red
        ),
        shapes = Shapes(small = RoundedCornerShape(10.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(20.dp))
    ) {
        // Only set the font here; leave color to LocalContentColor so button text stays white on navy.
        CompositionLocalProvider(LocalTextStyle provides TextStyle(fontFamily = Manrope)) {
            content()
        }
    }
}

@Composable
fun AadhaarEmblem(size: Int = 34, modifier: Modifier = Modifier) {
    Image(painter = painterResource(id = R.drawable.ic_aadhaar_splash), contentDescription = "Aadhaar",
        modifier = modifier.size(size.dp))
}

@Composable
fun BrandTopBar(title: String, subtitle: String = "Verifier", modifier: Modifier = Modifier) {
    Box(
        modifier.fillMaxWidth()
            .clip(RoundedCornerShape(bottomStart = 24.dp, bottomEnd = 24.dp))
            .background(Brush.verticalGradient(listOf(Aadhaar.NavyDark, Aadhaar.Navy)))
            .padding(horizontal = 20.dp, vertical = 18.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(46.dp).clip(RoundedCornerShape(12.dp)).background(Color.White).padding(6.dp),
                contentAlignment = Alignment.Center) { AadhaarEmblem(size = 34) }
            Spacer(Modifier.width(12.dp))
            Column {
                Text(title, color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                Text(subtitle, color = Color.White.copy(alpha = 0.78f), fontSize = 12.sp)
            }
        }
    }
}

@Composable
fun PrimaryButton(text: String, modifier: Modifier = Modifier, enabled: Boolean = true, onClick: () -> Unit) {
    Button(
        onClick = onClick, enabled = enabled,
        modifier = modifier.fillMaxWidth().height(52.dp), shape = RoundedCornerShape(10.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Aadhaar.Navy, disabledContainerColor = Aadhaar.Navy.copy(alpha = 0.35f))
    ) { Text(text, fontSize = 15.sp, fontWeight = FontWeight.Bold, color = Color.White) }
}

@Composable
fun SaffronButton(text: String, modifier: Modifier = Modifier, enabled: Boolean = true, onClick: () -> Unit) {
    Button(
        onClick = onClick, enabled = enabled,
        modifier = modifier.fillMaxWidth().height(52.dp), shape = RoundedCornerShape(10.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Aadhaar.Navy, disabledContainerColor = Aadhaar.Navy.copy(alpha = 0.35f))
    ) { Text(text, fontSize = 15.sp, fontWeight = FontWeight.Bold, color = Color.White) }
}

@Composable
fun OutlineActionButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick, modifier = modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(10.dp),
        border = androidx.compose.foundation.BorderStroke(1.5.dp, Aadhaar.Navy),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = Aadhaar.Navy)
    ) { Text(text, fontSize = 14.sp, fontWeight = FontWeight.Bold) }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(text.uppercase(), modifier = modifier, fontSize = 10.sp, fontWeight = FontWeight.Bold,
        color = Aadhaar.Muted, letterSpacing = 1.5.sp)
}

@Composable
fun TransportChip(label: String, selected: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Surface(
        onClick = onClick, modifier = modifier.height(42.dp), shape = RoundedCornerShape(21.dp),
        color = if (selected) Aadhaar.Navy else Aadhaar.Surface,
        border = androidx.compose.foundation.BorderStroke(1.dp, if (selected) Aadhaar.Navy else Aadhaar.Line)
    ) {
        Box(Modifier.fillMaxHeight().padding(horizontal = 8.dp), contentAlignment = Alignment.Center) {
            Text(label, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = if (selected) Color.White else Aadhaar.Muted)
        }
    }
}

@Composable
fun LottieSuccess(size: Int = 150, modifier: Modifier = Modifier) {
    val composition by rememberLottieComposition(LottieCompositionSpec.RawRes(R.raw.success_anim))
    LottieAnimation(composition = composition, iterations = 1, modifier = modifier.size(size.dp))
}
