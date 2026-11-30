"""Interface en ligne de commande de CryptoBox.

Sans argument, lance un menu interactif. Sinon, voir `python -m cryptobox --help`.
"""

from __future__ import annotations

import argparse
import sys

from . import caesar, substitution, transposition, vigenere
from .analysis import french_score
from .layers import crack, decrypt_chain, encrypt_chain, parse_layers
from .text import normalize
from .vigenere_crack import KeyGuess, find_key, guess_length

CIPHERS = {
    "caesar": caesar,
    "sub": substitution,
    "trans": transposition,
    "vig": vigenere,
}

# En dessous, le E n'est pas toujours la lettre la plus fréquente d'une colonne
SHORT_COLUMN = 50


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


def preview(text: str, full: bool, max_lines: int = 8, max_chars: int = 480) -> str:
    """Début du texte, sauf si full : un texte de 500 mots ne tient pas à l'écran."""
    text = text.strip("\n")
    if full:
        return text
    lines = text.splitlines()
    short = "\n".join(lines[:max_lines])[:max_chars]
    return short if short == text else short + "\n[...] (--full pour tout afficher)"


def print_key_guess(guess: KeyGuess, full: bool) -> None:
    """Tableau des colonnes (étapes 2 à 4), clé trouvée et texte déchiffré."""
    print(f"Clé de longueur {guess.length} : on découpe en {guess.length} colonnes.\n")
    print(f"{'col':>4}  {'lettres':>7}  {'plus fréquente':<14}  {'décalage = lettre - E':<21}"
          "  lettre de clé")
    for col in guess.columns:
        frequency = f"{col.top_letter} ({col.top_count} fois)"
        shift = f"{col.top_letter} - E = {col.shift}"
        print(f"{col.number:>4}  {col.size:>7}  {frequency:<14}  {shift:<21}  {col.key_letter}")
    if min(col.size for col in guess.columns) < SHORT_COLUMN:
        print(f"\nAttention : colonnes de moins de {SHORT_COLUMN} lettres, la lettre la plus "
              "fréquente n'est peut-être pas un E (texte trop court).")
    print(f"\nClé trouvée : {guess.key}\n")
    print("Texte déchiffré :")
    print(preview(guess.plaintext, full))


def print_length_search(chosen: KeyGuess, guesses: list[KeyGuess]) -> None:
    """Tableau L = 2 à 10 : clé proposée, indice de coïncidence, score, début du texte."""
    print("  L  clé proposée  IC      score  début du texte déchiffré")
    for g in guesses:
        start = normalize(g.plaintext)[:24]
        marker = "  <- retenue" if g is chosen else ""
        print(f"{g.length:>3}  {g.key:<12}  {g.coincidence:.4f}  {g.score:5.2f}  {start}{marker}")
    print(f"\nLongueur retenue : L = {chosen.length} "
          "(la plus petite qui donne un texte lisible)")
    if not chosen.readable:
        print("Attention : aucun candidat ne ressemble vraiment à du français "
              "(texte trop court, ou pas du Vigenère ?)")
    print()


def vigenere_crack(text: str, length: int | None, full: bool) -> None:
    letters = normalize(text)
    print(f"Texte chiffré : {len(letters)} lettres.\n")
    if length is None:
        guess, guesses = guess_length(text)
        print_length_search(guess, guesses)
    else:
        guess = find_key(text, length)
    print_key_guess(guess, full)


# --------------------------------------------------------------------------- arguments

def read_text(args: argparse.Namespace) -> str:
    """Texte lu dans un fichier (-f), passé en argument, ou lu sur l'entrée standard."""
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            text = f.read()
    elif args.text:
        text = " ".join(args.text)
    else:
        text = sys.stdin.read()
    if not normalize(text):
        raise ValueError("le texte ne contient aucune lettre A-Z")
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptobox",
        description="CryptoBox : César, substitution, transposition, Vigenère et "
                    "chiffrement multi-couches. Sans argument : menu interactif.",
    )
    sub = parser.add_subparsers(dest="cipher", metavar="{caesar,sub,trans,vig,chain}")

    def add_text(p: argparse.ArgumentParser) -> None:
        p.add_argument("text", nargs="*", help="texte (lu sur l'entrée standard si absent)")
        p.add_argument("-f", "--file", help="lire le texte dans un fichier")

    def add_encrypt_decrypt(actions, key_help: str, key_type=str) -> None:
        for action in ("encrypt", "decrypt"):
            a = actions.add_parser(action, help="chiffrer" if action == "encrypt" else "déchiffrer")
            a.add_argument("-k", "--key", type=key_type, required=True, help=key_help)
            add_text(a)

    # César
    p = sub.add_parser("caesar", help="chiffre de César : C = (M + k) mod 26")
    actions = p.add_subparsers(dest="action", required=True)
    add_encrypt_decrypt(actions, "décalage k", int)
    add_text(actions.add_parser("brute", help="force brute sur les 25 clés"))

    # Substitution, transposition
    p = sub.add_parser("sub", help="substitution avec une clé de 26 lettres")
    add_encrypt_decrypt(p.add_subparsers(dest="action", required=True), "alphabet de 26 lettres")
    p = sub.add_parser("trans", help="transposition par colonnes avec un mot-clé")
    add_encrypt_decrypt(p.add_subparsers(dest="action", required=True), "mot-clé")

    # Vigenère
    p = sub.add_parser("vig", help="Vigenère : chiffrer, déchiffrer, casser")
    actions = p.add_subparsers(dest="action", required=True)
    add_encrypt_decrypt(actions, "mot-clé")
    a = actions.add_parser("crack", help="retrouver la clé (longueur connue ou non)")
    a.add_argument("-L", "--length", type=int,
                   help="longueur de la clé (si absente : essai de L = 2 à 10)")
    a.add_argument("--full", action="store_true", help="afficher tout le texte déchiffré")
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
    elif args.action == "crack":
        vigenere_crack(text, args.length, args.full)
    else:
        module = CIPHERS[args.cipher]
        print(getattr(module, args.action)(text, args.key).rstrip("\n"))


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
 11. Vigenère      : chiffrer
 12. Vigenère      : déchiffrer
 13. Vigenère      : casser (retrouver la clé)
  0. Quitter
===========================================
Astuce : pour un long texte, tapez @chemin/du/fichier.txt"""

MENU_CHOICES = {str(i) for i in range(1, 14)}

LAYERS_PROMPT = "Couches dans l'ordre de chiffrement (ex. trans:PORTE,caesar:?,sub:<clé>) : "


def ask_int(prompt: str, allow_empty: bool = False) -> int | None:
    while True:
        answer = input(prompt).strip()
        if allow_empty and not answer:
            return None
        try:
            return int(answer)
        except ValueError:
            print("  Entrez un nombre entier.")


def ask_text() -> str:
    """Texte saisi au clavier, ou contenu d'un fichier si la saisie commence par @."""
    text = input("Texte (ou @fichier) : ")
    if text.startswith("@"):
        try:
            with open(text[1:].strip(), encoding="utf-8") as f:
                return f.read()
        except OSError as error:
            raise ValueError(f"impossible de lire le fichier : {error}") from None
    return text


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
            text = ask_text()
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
            elif choice == "10":
                print()
                chain_crack(text, input(LAYERS_PROMPT))
                continue
            elif choice in {"11", "12"}:
                key = input("Clé : ")
                result = (vigenere.encrypt if choice == "11" else vigenere.decrypt)(text, key)
            else:  # choix 13
                length = ask_int("Longueur de la clé (Entrée si inconnue) : ", allow_empty=True)
                print()
                vigenere_crack(text, length, full=True)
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
    except (ValueError, OSError) as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0
