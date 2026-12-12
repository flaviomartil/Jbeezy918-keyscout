"""Tests never download the live API list."""
import os

os.environ["KEYSCOUT_NO_CATALOG_UPDATE"] = "1"
