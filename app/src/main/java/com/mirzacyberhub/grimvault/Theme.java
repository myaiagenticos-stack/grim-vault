package com.mirzacyberhub.grimvault;

import android.graphics.Color;

/** GRIM VAULT premium theme palettes. All dark, AMOLED-friendly for the Spark 20 Pro+. */
public final class Theme {
    public final String name;
    public final int bgTop, bgBottom, accent, accent2, card, cardStroke, text, subText, danger;

    private Theme(String name, String bgTop, String bgBottom, String accent, String accent2,
                  String card, String cardStroke, String text, String subText) {
        this.name = name;
        this.bgTop = Color.parseColor(bgTop);
        this.bgBottom = Color.parseColor(bgBottom);
        this.accent = Color.parseColor(accent);
        this.accent2 = Color.parseColor(accent2);
        this.card = Color.parseColor(card);
        this.cardStroke = Color.parseColor(cardStroke);
        this.text = Color.parseColor(text);
        this.subText = Color.parseColor(subText);
        this.danger = Color.parseColor("#FF4D6D");
    }

    public static final Theme[] ALL = {
        new Theme("Obsidian Emerald", "#04120C", "#05070A", "#00E5A0", "#00B4FF",
                "#0D1A14", "#1E4D3A", "#F2FFF9", "#8FB8A8"),
        new Theme("Royal Violet", "#120826", "#07050F", "#A855F7", "#EC4899",
                "#1A1030", "#3B2566", "#FAF5FF", "#B8A6D9"),
        new Theme("Crimson Noir", "#1A0508", "#0A0506", "#FF3355", "#FF8A00",
                "#220A0E", "#57202B", "#FFF5F6", "#C99AA2"),
        new Theme("Ocean Sapphire", "#04101F", "#04070D", "#2EA6FF", "#00E5C7",
                "#0A1828", "#1D4066", "#F0F8FF", "#93B4D4"),
        new Theme("Golden Onyx", "#171106", "#0A0805", "#F5C542", "#FF7A18",
                "#211809", "#57431A", "#FFFBEF", "#C9B48A"),
        new Theme("Ghost Mono", "#101114", "#050506", "#E8EAF0", "#8A93A6",
                "#17181C", "#34373F", "#FFFFFF", "#9AA0AE"),
    };

    public static Theme get(int i) {
        if (i < 0 || i >= ALL.length) return ALL[0];
        return ALL[i];
    }
}
