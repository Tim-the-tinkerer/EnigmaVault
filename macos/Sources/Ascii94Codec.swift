import Foundation

enum Ascii94Codec {
    static func encodeBytes(_ data: Data) -> String {
        var symbols = ""
        symbols.reserveCapacity(data.count * 2)
        let n = Ascii94Symbols.alphabetSize
        for byte in data {
            let value = Int(byte)
            symbols.append(Ascii94Symbols.indexToChar(value / n))
            symbols.append(Ascii94Symbols.indexToChar(value % n))
        }
        return symbols
    }

    static func decodeBytes(_ symbols: String) -> Data? {
        let filtered = Ascii94Symbols.filteredSymbols(symbols)
        guard filtered.count % 2 == 0 else { return nil }

        var output = Data()
        output.reserveCapacity(filtered.count / 2)
        let n = Ascii94Symbols.alphabetSize

        var iterator = filtered.makeIterator()
        while let first = iterator.next(), let second = iterator.next() {
            guard let high = Ascii94Symbols.charToIndex(first),
                  let low = Ascii94Symbols.charToIndex(second) else {
                return nil
            }
            let value = high * n + low
            guard value <= 255 else { return nil }
            output.append(UInt8(value))
        }

        return output
    }
}
