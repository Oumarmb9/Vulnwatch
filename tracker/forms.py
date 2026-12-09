# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Forms for VulnWatch."""

from django import forms

from .models import Watch


class WatchForm(forms.ModelForm):
    """Add a product to the user's watchlist. The owner is set in the view."""

    class Meta:
        model = Watch
        fields = ["vendor", "product"]
        widgets = {
            "vendor": forms.TextInput(attrs={"class": "form-control", "placeholder": "apache"}),
            "product": forms.TextInput(attrs={"class": "form-control", "placeholder": "log4j"}),
        }

    def clean(self):
        cleaned = super().clean()
        # Normalize so "Apache" and "apache " count as the same watch.
        cleaned["vendor"] = (cleaned.get("vendor") or "").strip().lower()
        cleaned["product"] = (cleaned.get("product") or "").strip().lower()
        if not cleaned["product"]:
            self.add_error("product", "Enter a product name.")
        return cleaned
