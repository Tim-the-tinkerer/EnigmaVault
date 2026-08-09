import Foundation

/// Printable ASCII alphabet for the ASCII-94 cipher suite (0x21–0x7E, no space).
/// Case-sensitive: 'A' and 'a' are distinct symbols.
enum Ascii94Symbols {
    /// Printable ASCII 0x21–0x7E (no space). Built at runtime so quotes/backslashes need no escaping.
    static let alphabet: String = {
        String((0x21...0x7E).map { Character(UnicodeScalar($0)!) })
    }()
    static let alphabetSize = 94
    static let denseBlockBytes = 17
    static let denseBlockSymbols = 21

    static func isValidSymbol(_ character: Character) -> Bool {
        guard character.isASCII, let value = character.asciiValue else { return false }
        return value >= 0x21 && value <= 0x7E
    }

    static func isValidField(_ value: String) -> Bool {
        value.allSatisfy { $0 == " " || isValidSymbol($0) }
    }

    static func charToIndex(_ character: Character) -> Int? {
        guard isValidSymbol(character), let value = character.asciiValue else { return nil }
        return Int(value - 0x21)
    }

    static func indexToChar(_ index: Int) -> Character {
        let normalized = ((index % alphabetSize) + alphabetSize) % alphabetSize
        let scalar = UInt8(0x21 + normalized)
        return Character(UnicodeScalar(scalar))
    }

    static func filteredSymbols(_ text: String) -> String {
        String(text.filter { isValidSymbol($0) })
    }
}
