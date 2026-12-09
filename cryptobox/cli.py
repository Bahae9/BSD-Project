"""Interface en ligne de commande de CryptoBox.

Sans argument, lance un menu interactif. Sinon, voir `python -m cryptobox --help`.
"""

from __future__ import annotations

import argparse
import sys
import time

from . import caesar, hashing, rsa, substitution, transposition, vigenere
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

def print_result(value: object) -> None:
    print(f"\nRésultat : {value}")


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


def print_keys(key: rsa.KeyPair) -> None:
    """Détaille la fabrication des clés, étape par étape."""
    print(f"p = {key.p}, q = {key.q}, e = {key.e}\n")
    print(f"n   = p × q           = {key.p} × {key.q} = {key.n}")
    print(f"phi = (p-1) × (q-1)   = {key.p - 1} × {key.q - 1} = {key.phi}")
    print(f"d   = {key.d}   (car ({key.e} × {key.d}) mod {key.phi} = "
          f"{(key.e * key.d) % key.phi})\n")
    print(f"Clé publique (n, e) = ({key.n}, {key.e})   -> pour chiffrer")
    print(f"Clé privée   (n, d) = ({key.n}, {key.d})   -> pour déchiffrer")


def rsa_crack(numbers: list[int], n: int, e: int) -> None:
    """Casse une clé publique et déchiffre, en montrant chaque étape."""
    print(f"Clé publique seule : n = {n}, e = {e}\n")
    key = rsa.break_public_key(n, e)
    print(f"Étape 1 · diviseurs de n : p = {key.p}, q = {key.q}"
          f"   ({key.p} × {key.q} = {key.n})")
    print(f"Étape 2 · phi = ({key.p} - 1) × ({key.q} - 1) = {key.phi}")
    print(f"Étape 3 · d   = {key.d}   (car ({key.e} × {key.d}) mod {key.phi} = 1)")
    print(f"Étape 4 · déchiffrement avec la clé privée ({key.n}, {key.d})\n")
    print(f"Message chiffré : {' '.join(str(c) for c in numbers)}")
    print_result(rsa.decrypt_word(numbers, key.n, key.d))


def print_comparison(comparison: hashing.Comparison) -> None:
    print(f"{comparison.first} : {comparison.first_hash}")
    print(f"{comparison.second} : {comparison.second_hash}")
    if comparison.identical:
        print("\nLes deux fichiers sont IDENTIQUES (même empreinte).")
    else:
        print("\nLes deux fichiers sont DIFFERENTS : l'un des deux a été modifié.")


def hash_crack(digest: str, length: int) -> None:
    """Force brute sur un mot de passe de `length` lettres majuscules."""
    digest = hashing.validate_hash(digest)
    total = 26 ** length
    print(f"Empreinte cherchée : {digest}")
    print(f"Essai de tous les mots de {length} lettres majuscules "
          f"(26^{length} = {total} possibilités)...\n")
    start = time.perf_counter()
    search = hashing.find_password(digest, length)
    elapsed = time.perf_counter() - start
    if search.found:
        print(f"Mot de passe trouvé : {search.password}")
        print(f"({search.tried} mots essayés sur {search.total}, en {elapsed:.1f} s)")
    else:
        print(f"Aucun mot de {length} lettres majuscules ne donne cette empreinte "
              f"({search.total} essais, en {elapsed:.1f} s)")


# --------------------------------------------------------------------------- arguments

def read_text(args: argparse.Namespace, require_letters: bool = True) -> str:
    """Texte lu dans un fichier (-f), passé en argument, ou lu sur l'entrée standard.

    Les chiffrements ont besoin de lettres A-Z ; SHA-256 accepte n'importe quoi,
    y compris le texte vide.
    """
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            text = f.read()
    elif args.text:
        text = " ".join(args.text)
    else:
        text = sys.stdin.read()
    if require_letters and not normalize(text):
        raise ValueError("le texte ne contient aucune lettre A-Z")
    return text


def parse_numbers(text: str) -> list[int]:
    """Suite de nombres séparés par des espaces ou des virgules."""
    numbers = []
    for part in text.replace(",", " ").split():
        try:
            numbers.append(int(part))
        except ValueError:
            raise ValueError(f"« {part} » n'est pas un nombre entier") from None
    if not numbers:
        raise ValueError("aucun nombre donné")
    return numbers


def read_numbers(args: argparse.Namespace) -> list[int]:
    """Nombres lus dans un fichier (-f), passés en arguments, ou sur l'entrée standard."""
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            return parse_numbers(f.read())
    return parse_numbers(" ".join(args.numbers) if args.numbers else sys.stdin.read())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptobox",
        description="CryptoBox : César, substitution, transposition, Vigenère, RSA jouet "
                    "et empreintes SHA-256. Sans argument : menu interactif.",
    )
    sub = parser.add_subparsers(dest="cipher", metavar="{caesar,sub,trans,vig,chain,rsa,hash}")

    def add_text(p: argparse.ArgumentParser) -> None:
        p.add_argument("text", nargs="*", help="texte (lu sur l'entrée standard si absent)")
        p.add_argument("-f", "--file", help="lire le texte dans un fichier")

    def add_numbers(p: argparse.ArgumentParser) -> None:
        p.add_argument("numbers", nargs="*", help="nombres séparés par des espaces")
        p.add_argument("-f", "--file", help="lire les nombres dans un fichier")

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

    # RSA jouet
    p = sub.add_parser(
        "rsa",
        help="RSA jouet : clés, chiffrer, déchiffrer, casser",
        description="Un mot est chiffré lettre par lettre (A = 0 ... Z = 25), "
                    "ce qui donne un nombre par lettre. Il faut n > 25.",
    )
    actions = p.add_subparsers(dest="action", required=True)
    a = actions.add_parser("keys", help="fabriquer les clés à partir de p, q et e")
    a.add_argument("-p", type=int, required=True, help="premier nombre premier")
    a.add_argument("-q", type=int, required=True, help="second nombre premier")
    a.add_argument("-e", type=int, required=True, help="exposant public")
    a = actions.add_parser("encrypt", help="chiffrer un mot avec la clé publique (n, e)")
    a.add_argument("-n", type=int, required=True, help="modulo n")
    a.add_argument("-e", type=int, required=True, help="exposant public e")
    add_text(a)
    a = actions.add_parser("decrypt", help="déchiffrer des nombres avec la clé privée (n, d)")
    a.add_argument("-n", type=int, required=True, help="modulo n")
    a.add_argument("-d", type=int, required=True, help="exposant privé d")
    add_numbers(a)
    a = actions.add_parser("crack", help="casser une clé publique (n, e) et déchiffrer")
    a.add_argument("-n", type=int, required=True, help="modulo n")
    a.add_argument("-e", type=int, required=True, help="exposant public e")
    add_numbers(a)

    # SHA-256
    p = sub.add_parser("hash", help="empreintes SHA-256 : texte, fichier, comparaison")
    actions = p.add_subparsers(dest="action", required=True)
    add_text(actions.add_parser("text", help="empreinte d'un texte"))
    a = actions.add_parser("file", help="empreinte d'un fichier")
    a.add_argument("path", help="chemin du fichier")
    a = actions.add_parser("compare", help="comparer deux fichiers")
    a.add_argument("first", help="premier fichier")
    a.add_argument("second", help="second fichier")
    a = actions.add_parser("crack", help="retrouver un mot de passe par force brute")
    a.add_argument("digest", nargs="?", help="empreinte SHA-256 cherchée")
    a.add_argument("-f", "--file", help="lire l'empreinte dans un fichier")
    a.add_argument("-L", "--length", type=int, default=4,
                   help="nombre de lettres du mot de passe (4 par défaut)")

    return parser


def run_rsa(args: argparse.Namespace) -> None:
    if args.action == "keys":
        print_keys(rsa.make_keys(args.p, args.q, args.e))
    elif args.action == "encrypt":
        numbers = rsa.encrypt_word(read_text(args), args.n, args.e)
        print(" ".join(str(c) for c in numbers))
    elif args.action == "decrypt":
        print(rsa.decrypt_word(read_numbers(args), args.n, args.d))
    else:  # crack
        rsa_crack(read_numbers(args), args.n, args.e)


def run_hash(args: argparse.Namespace) -> None:
    if args.action == "text":
        print(hashing.hash_text(read_text(args, require_letters=False)))
    elif args.action == "file":
        print(hashing.hash_file(args.path))
    elif args.action == "compare":
        print_comparison(hashing.compare_files(args.first, args.second))
    else:  # crack
        if args.file:
            with open(args.file, encoding="utf-8") as f:
                digest = f.read()
        elif args.digest:
            digest = args.digest
        else:
            digest = sys.stdin.read()
        hash_crack(digest, args.length)


def run(args: argparse.Namespace) -> None:
    if args.cipher == "rsa":
        run_rsa(args)
        return
    if args.cipher == "hash":
        run_hash(args)
        return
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


def ask_text(prompt: str = "Texte (ou @fichier) : ") -> str:
    """Texte saisi au clavier, ou contenu d'un fichier si la saisie commence par @."""
    text = input(prompt)
    if text.startswith("@"):
        try:
            with open(text[1:].strip(), encoding="utf-8") as f:
                return f.read()
        except OSError as error:
            raise ValueError(f"impossible de lire le fichier : {error}") from None
    return text


def ask_numbers(prompt: str = "Nombres (ou @fichier) : ") -> list[int]:
    return parse_numbers(ask_text(prompt))


def menu_caesar(action: str):
    def handler() -> None:
        text = ask_text()
        print_result(getattr(caesar, action)(text, ask_int("Clé k : ")))
    return handler


def menu_keyed(module, action: str, key_prompt: str):
    def handler() -> None:
        text = ask_text()
        print_result(getattr(module, action)(text, input(key_prompt)))
    return handler


def menu_caesar_brute() -> None:
    text = ask_text()
    print()
    caesar_brute(text)


def menu_chain(action: str):
    def handler() -> None:
        text = ask_text()
        layers = parse_layers(split_layers(input(LAYERS_PROMPT)))
        run_chain = encrypt_chain if action == "encrypt" else decrypt_chain
        print_result(run_chain(text, layers))
    return handler


def menu_chain_crack() -> None:
    text = ask_text()
    specs = input(LAYERS_PROMPT)
    print()
    chain_crack(text, specs)


def menu_vigenere_crack() -> None:
    text = ask_text()
    length = ask_int("Longueur de la clé (Entrée si inconnue) : ", allow_empty=True)
    print()
    vigenere_crack(text, length, full=True)


def menu_rsa_keys() -> None:
    p, q, e = ask_int("p (premier) : "), ask_int("q (premier) : "), ask_int("e : ")
    print()
    print_keys(rsa.make_keys(p, q, e))


def menu_rsa_encrypt() -> None:
    n, e = ask_int("n : "), ask_int("e : ")
    numbers = rsa.encrypt_word(ask_text("Mot : "), n, e)
    print_result(" ".join(str(c) for c in numbers))


def menu_rsa_decrypt() -> None:
    n, d = ask_int("n : "), ask_int("d : ")
    print_result(rsa.decrypt_word(ask_numbers(), n, d))


def menu_rsa_crack() -> None:
    n, e = ask_int("n : "), ask_int("e : ")
    numbers = ask_numbers()
    print()
    rsa_crack(numbers, n, e)


def menu_hash_text() -> None:
    print_result(hashing.hash_text(ask_text()))


def menu_hash_file() -> None:
    print_result(hashing.hash_file(input("Chemin du fichier : ").strip()))


def menu_hash_compare() -> None:
    first = input("Premier fichier : ").strip()
    second = input("Second fichier : ").strip()
    print()
    print_comparison(hashing.compare_files(first, second))


def menu_hash_crack() -> None:
    digest = input("Empreinte SHA-256 : ").strip()
    length = ask_int("Nombre de lettres (Entrée pour 4) : ", allow_empty=True) or 4
    print()
    hash_crack(digest, length)


# (numéro, libellé, fonction) ; numéro vide = titre de section
MENU_ENTRIES: list[tuple[str, str, object]] = [
    ("", "-- TP 1 : chiffrements classiques --", None),
    ("1", "César         : chiffrer", menu_caesar("encrypt")),
    ("2", "César         : déchiffrer", menu_caesar("decrypt")),
    ("3", "César         : force brute (25 clés)", menu_caesar_brute),
    ("4", "Substitution  : chiffrer", menu_keyed(substitution, "encrypt", "Clé (26 lettres) : ")),
    ("5", "Substitution  : déchiffrer", menu_keyed(substitution, "decrypt", "Clé (26 lettres) : ")),
    ("6", "Transposition : chiffrer", menu_keyed(transposition, "encrypt", "Mot-clé : ")),
    ("7", "Transposition : déchiffrer", menu_keyed(transposition, "decrypt", "Mot-clé : ")),
    ("8", "Multi-couches : chiffrer", menu_chain("encrypt")),
    ("9", "Multi-couches : déchiffrer", menu_chain("decrypt")),
    ("10", "Multi-couches : casser une clé César inconnue", menu_chain_crack),
    ("", "-- TP 2 : Vigenère --", None),
    ("11", "Vigenère      : chiffrer", menu_keyed(vigenere, "encrypt", "Clé : ")),
    ("12", "Vigenère      : déchiffrer", menu_keyed(vigenere, "decrypt", "Clé : ")),
    ("13", "Vigenère      : casser (retrouver la clé)", menu_vigenere_crack),
    ("", "-- TP 3 : RSA jouet et SHA-256 --", None),
    ("14", "RSA           : fabriquer les clés (p, q, e)", menu_rsa_keys),
    ("15", "RSA           : chiffrer un mot", menu_rsa_encrypt),
    ("16", "RSA           : déchiffrer des nombres", menu_rsa_decrypt),
    ("17", "RSA           : casser une clé publique", menu_rsa_crack),
    ("18", "SHA-256       : empreinte d'un texte", menu_hash_text),
    ("19", "SHA-256       : empreinte d'un fichier", menu_hash_file),
    ("20", "SHA-256       : comparer deux fichiers", menu_hash_compare),
    ("21", "SHA-256       : retrouver un mot de passe", menu_hash_crack),
    ("", "", None),
    ("0", "Quitter", None),
]

HANDLERS = {number: handler for number, _, handler in MENU_ENTRIES if handler}

MENU = "\n".join(
    ["", "=" * 52, "                     CryptoBox"]
    + [f"{number:>3}. {label}" if number else (f"     {label}" if label else "")
       for number, label, _ in MENU_ENTRIES]
    + ["=" * 52, "Astuce : pour un long texte, tapez @chemin/du/fichier.txt"]
)


def interactive() -> None:
    while True:
        print(MENU)
        try:
            choice = input("Choix : ").strip()
            if choice == "0":
                return
            handler = HANDLERS.get(choice)
            if handler is None:
                print("Choix invalide.")
                continue
            handler()
        except (ValueError, OSError) as error:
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
