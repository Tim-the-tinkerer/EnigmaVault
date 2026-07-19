import Foundation

enum Alpha36Symbols {
    static let alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    static let alphabetSize = 36

    static func isValidSymbol(_ character: Character) -> Bool {
        guard character.isASCII else { return false }
        if character >= "0", character <= "9" { return true }
        if character.isLetter, character.isUppercase { return true }
        return false
    }

    static func isValidField(_ value: String) -> Bool {
        value.allSatisfy { $0 == " " || isValidSymbol($0) }
    }

    static func charToIndex(_ character: Character) -> Int? {
        guard let scalar = character.uppercased().first, scalar.isASCII else { return nil }
        if scalar >= "0", scalar <= "9", let value = scalar.asciiValue, let base = Character("0").asciiValue {
            return Int(value - base)
        }
        if scalar >= "A", scalar <= "Z", let value = scalar.asciiValue, let base = Character("A").asciiValue {
            return 10 + Int(value - base)
        }
        return nil
    }

    static func indexToChar(_ index: Int) -> Character {
        let normalized = ((index % alphabetSize) + alphabetSize) % alphabetSize
        let scalar = UInt8(alphabet.utf8[alphabet.index(alphabet.startIndex, offsetBy: normalized)])
        return Character(UnicodeScalar(scalar))
    }

    static func filteredSymbols(_ text: String) -> String {
        String(text.filter { isValidSymbol($0) })
    }
}