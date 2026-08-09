import Foundation

enum CipherMachine {
    case classic(EnigmaMachine)
    case alpha36(Alpha36Machine)
    case ascii(Ascii94Machine)

    init(configuration: EnigmaConfiguration) throws {
        let validated = try configuration.validated()
        switch validated.resolvedCipherSuite {
        case .classic:
            self = .classic(try EnigmaMachine(configuration: validated))
        case .alpha36:
            self = .alpha36(try Alpha36Machine(configuration: validated))
        case .ascii:
            self = .ascii(try Ascii94Machine(configuration: validated))
        }
    }

    func processMessage(_ text: String) -> String {
        switch self {
        case .classic(let machine):
            return machine.processMessage(text)
        case .alpha36(let machine):
            return machine.processMessage(text)
        case .ascii(let machine):
            return machine.processMessage(text)
        }
    }

    func processMessageInChunks(
        _ text: String,
        chunkSize: Int = 1_048_576,
        cancellation: OperationCancellation? = nil
    ) -> String {
        switch self {
        case .classic(let machine):
            return machine.processMessageInChunks(text, chunkSize: chunkSize)
        case .alpha36(let machine):
            return machine.processMessageInChunks(text, chunkSize: chunkSize, cancellation: cancellation)
        case .ascii(let machine):
            return machine.processMessageInChunks(text, chunkSize: chunkSize, cancellation: cancellation)
        }
    }

    func processMessageFromSymbolFile(
        at url: URL,
        to output: FileHandle,
        chunkSize: Int = 1_048_576,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        switch self {
        case .classic(let machine):
            try machine.processMessageFromLetterFile(
                at: url, to: output, chunkSize: chunkSize,
                onProgress: onProgress, cancellation: cancellation)
        case .alpha36(let machine):
            try machine.processMessageFromSymbolFile(
                at: url, to: output, chunkSize: chunkSize,
                onProgress: onProgress, cancellation: cancellation)
        case .ascii(let machine):
            try machine.processMessageFromSymbolFile(
                at: url, to: output, chunkSize: chunkSize,
                onProgress: onProgress, cancellation: cancellation)
        }
    }

    func reset(to configuration: EnigmaConfiguration) {
        switch self {
        case .classic(let machine):
            machine.reset(
                rotorNames: configuration.rotorNames,
                reflector: configuration.reflector,
                rings: configuration.rings,
                positions: configuration.positions
            )
        case .alpha36(let machine):
            machine.reset(
                rotorNames: configuration.rotorNames,
                reflector: configuration.reflector,
                rings: configuration.rings,
                positions: configuration.positions
            )
        case .ascii(let machine):
            machine.reset(
                rotorNames: configuration.rotorNames,
                reflector: configuration.reflector,
                rings: configuration.rings,
                positions: configuration.positions
            )
        }
    }
}