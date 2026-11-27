"""Interface en ligne de commande de CryptoBox.

Sans argument, lance un menu interactif. Sinon, voir `python -m cryptobox --help`.
"""

from __future__ import annotations

import argparse
import sys

from . import caesar, substitution, transposition
from .analysis import french_score
from .layers import crack, decrypt_chain, encrypt_chain, parse_layers
from .text import normalize

CIPHERS = {
    "caesar": caesar,
    "sub": substitution,
    "trans": transposition,
}


# --------------------------------------------------------------------------- affichage

def print_brute_force(results: list[tuple[int, str, float]]) -> None:
    """Affiche les 25 candidats dans l'ordre des clés et signale le plus lisible."""
    best_key = max(results, key=lambda r: r[2])[0]
    print(f"{'k':>3}  {'texte':<30} score")
    for key, text, score in sorted(results):
        marker = "  <- le plus lisible" if key == best_key else ""
        print(f"{key:>3}  {text:<30} {score:6.2f}{marker}")
    best = next(r for r in results if r[0] == best_key)
    print(f"\nMeilleur candidat : k = {best[0]} -> {best[1]}")


def caesar_brute(text: str) -> None:
    print_brute_force([(k, p, french_score(p)) for k, p in caesar.brute_force(text)])


def chain_crack(text: str, layer_specs: str) -> None:
    layers = parse_layers(split_layers(layer_specs))
    print("Couches (ordre de chiffrement) : " + " -> ".join(map(str, layers)))
    print("Déchiffrement (ordre inverse)  : " + " -> ".join(map(str, reversed(layers))) + "\n")
    print_brute_force([(c.key, c.plaintext, c.score) for c in crack(text, layers)])


def split_layers(spec: str) -> list[str]:
    return [part for part in (p.strip() for p in spec.split(",")) if part]


# --------------------------------------------------------------------------- arguments

def read_text(args: argparse.Namespace) -> str:
    """Texte passé en argument, ou lu sur l'entrée standard."""
    text = " ".join(args.text) if args.text else sys.stdin.read()
    if not normalize(text):
        raise ValueError("le texte ne contient aucune lettre A-Z")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptobox",
        description="CryptoBox : César, substitution, transposition et chiffrement multi-couches. "
                    "Sans argument : menu interactif.",
    )
    sub = parser.add_subparsers(dest="cipher", metavar="{caesar,sub,trans,chain}")

    def add_text(p: argparse.ArgumentParser) -> None:
        p.add_argument("text", nargs="*", help="texte (lu sur l'entrée standard si absent)")

    # César
    p = sub.add_parser("caesar", help="chiffre de César : C = (M + k) mod 26")
    actions = p.add_subparsers(dest="action", required=True)
    for action in ("encrypt", "decrypt"):
        a = actions.add_parser(action, help="chiffrer" if action == "encrypt" else "déchiffrer")
        a.add_argument("-k", "--key", type=int, required=True, help="décalage k")
        add_text(a)
    add_text(actions.add_parser("brute", help="force brute sur les 25 clés"))

    # Substitution et transposition
    for name, label, key_help in (
        ("sub", "substitution avec une clé de 26 lettres", "alphabet de 26 lettres"),
        ("trans", "transposition par colonnes avec un mot-clé", "mot-clé"),
    ):
        p = sub.add_parser(name, help=label)
        actions = p.add_subparsers(dest="action", required=True)
        for action in ("encrypt", "decrypt"):
            a = actions.add_parser(action, help="chiffrer" if action == "encrypt" else "déchiffrer")
            a.add_argument("-k", "--key", required=True, help=key_help)
            add_text(a)

    # Multi-couches
    p = sub.add_parser(
        "chain",
        help="plusieurs couches à la suite",
        description="Couches séparées par des virgules, dans l'ordre du CHIFFREMENT, ex. "
                    "\"trans:PORTE,caesar:?,sub:ICBEUOVJPFNRQGDYHATWXKZMSL\". "
                    "« caesar:? » = clé inconnue (commande crack).",
    )
    actions = p.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("encrypt", "appliquer les couches dans l'ordre"),
        ("decrypt", "retirer les couches dans l'ordre inverse"),
        ("crack", "retrouver la clé César inconnue par force brute"),
    ):
        a = actions.add_parser(action, help=help_text)
        a.add_argument("-l", "--layers", required=True, help="ex. trans:PORTE,caesar:3,sub:<clé>")
        add_text(a)

    return parser


def run(args: argparse.Namespace) -> None:
    text = read_text(args)
    if args.cipher == "chain":
        if args.action == "crack":
            chain_crack(text, args.layers)
            return
        layers = parse_layers(split_layers(args.layers))
        run_chain = encrypt_chain if args.action == "encrypt" else decrypt_chain
        print(run_chain(text, layers))
    elif args.action == "brute":
        caesar_brute(text)
    else:
        module = CIPHERS[args.cipher]
        print(getattr(module, args.action)(text, args.key))


# --------------------------------------------------------------------------- menu

MENU = """
================ CryptoBox ================
  1. César         : chiffrer
  2. César         : déchiffrer
  3. César         : force brute (25 clés)
  4. Substitution  : chiffrer
  5. Substitution  : déchiffrer
  6. Transposition : chiffrer
  7. Transposition : déchiffrer
  8. Multi-couches : chiffrer
  9. Multi-couches : déchiffrer
 10. Multi-couches : casser une clé César inconnue
  0. Quitter
==========================================="""

MENU_CHOICES = {str(i) for i in range(1, 11)}

LAYERS_PROMPT = "Couches dans l'ordre de chiffrement (ex. trans:PORTE,caesar:?,sub:<clé>) : "


def ask_int(prompt: str) -> int:
    while True:
        try:
            return int(input(prompt))
        except ValueError:
            print("  Entrez un nombre entier.")


def interactive() -> None:
    while True:
        print(MENU)
        try:
            choice = input("Choix : ").strip()
            if choice == "0":
                return
            if choice not in MENU_CHOICES:
                print("Choix invalide.")
                continue
            text = input("Texte : ")
            if choice == "1":
                result = caesar.encrypt(text, ask_int("Clé k : "))
            elif choice == "2":
                result = caesar.decrypt(text, ask_int("Clé k : "))
            elif choice == "3":
                print()
                caesar_brute(text)
                continue
            elif choice in {"4", "5"}:
                key = input("Clé (26 lettres) : ")
                result = (substitution.encrypt if choice == "4" else substitution.decrypt)(text, key)
            elif choice in {"6", "7"}:
                key = input("Mot-clé : ")
                result = (transposition.encrypt if choice == "6" else transposition.decrypt)(text, key)
            elif choice in {"8", "9"}:
                layers = parse_layers(split_layers(input(LAYERS_PROMPT)))
                result = (encrypt_chain if choice == "8" else decrypt_chain)(text, layers)
            else:  # choix 10
                print()
                chain_crack(text, input(LAYERS_PROMPT))
                continue
            print(f"\nRésultat : {result}")
        except ValueError as error:
            print(f"\nErreur : {error}")
        except (EOFError, KeyboardInterrupt):
            print()
            return


# --------------------------------------------------------------------------- point d'entrée

def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        interactive()
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cipher is None:
        parser.print_help()
        return 1
    try:
        run(args)
    except ValueError as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0
