"""SAHTE demo uygulamasi."""
import os

DEBUG = True  # kalkan:ignore DEMO-DEBUG-001


def main():
    # TODO: kimlik dogrulamayi ekle
    token = os.environ.get("TOKEN")
    print("basladi", bool(token))


if __name__ == "__main__":
    main()
