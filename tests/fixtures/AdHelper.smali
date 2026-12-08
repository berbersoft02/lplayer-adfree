.class public Lcom/lplayer/ads/AdHelper;
.super Ljava/lang/Object;
.source "AdHelper.java"

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static loadAd(Landroid/app/Activity;)V
    .registers 2
    .param p0, "activity"    # Landroid/app/Activity;

    .prologue
    const-string v0, "ca-app-pub-3940256099942544/1033173712"
    invoke-static {p0, v0}, Lcom/google/android/gms/ads/interstitial/InterstitialAd;->load(Landroid/content/Context;Ljava/lang/String;)V
    return-void
.end method

.method public static showInterstitial(Landroid/app/Activity;)V
    .registers 1
    .param p0, "activity"    # Landroid/app/Activity;

    .prologue
    invoke-static {p0}, Lcom/lplayer/ads/AdHelper;->loadAd(Landroid/app/Activity;)V
    return-void
.end method
