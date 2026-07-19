import Foundation

enum Alpha36Codec {
    static func encodeBytes(_ data: Data) -> String {
        var symbols = ""
        symbols.reserveCapacity(data.count * 2)
        for byte in data {
            let value = Int(byte)
            symbols.append(Alpha36Symbols.indexToChar(value / 36))
            symbols.append(Alpha36Symbols.indexToChar(value % 36))
        }
        return symbols
    }

    static func decodeBytes(_ symbols: String) -> Data? {
        let filtered = Alpha36Symbols.filteredSymbols(symbols)
        guard filtered.count % 2 == 0 else { return nil }

        var output = Data()
        output.reserveCapacity(filtered.count / 2)

        var iterator = filtered.makeIterator()
        while let first = iterator.next(), let second = iterator.next() {
            guard let high = Alpha36Symbols.charToIndex(first),
                  let low = Alpha36Symbols.charToIndex(second) else {
                return nil
            }
            let value = high * 36 + low
            guard value <= 255 else { return nil }
            output.append(UInt8(value))
        }

        return output
    }
}