namespace Rbt.Ssh

open System
open System.IO
open System.Net.Sockets
open System.Security.Cryptography
open System.Text

/// Cached per-direction cipher, incremental HMAC, and reusable packet buffer
/// eliminating per-block Aes.Create(), per-packet HMACSHA256, and Array.append chains.
type DirectionCrypto internal (encKey: byte[], macKey: byte[]) =
    let cipher = new Crypto.Aes256CtrCipher(encKey)
    let hmac = new Crypto.IncrementalHmacSha256(macKey)
    let mutable packetBuf = Array.zeroCreate<byte> 4096

    member _.Cipher = cipher
    member _.Hmac = hmac
    member _.EnsureBuffer(needed: int) =
        if packetBuf.Length < needed then
            let mutable nextCap = max 4096 packetBuf.Length
            while nextCap < needed do nextCap <- nextCap * 2
            let old = packetBuf
            packetBuf <- Array.zeroCreate<byte> nextCap
            CryptographicOperations.ZeroMemory(Span<byte>(old))
        packetBuf
    member _.KeyMatches(otherEncKey: byte[], otherMacKey: byte[]) =
        obj.ReferenceEquals(encKey, otherEncKey) && obj.ReferenceEquals(macKey, otherMacKey)

type TransportState = {
    ClientVersion: string option
    ServerVersion: string
    EncryptionEnabled: bool
    ClientToServerSequence: uint32
    ServerToClientSequence: uint32
    Keys: DerivedKeys option
    ClientToServerIV: byte[] option
    ServerToClientIV: byte[] option
    Role: ConnectionRole
    ReadCrypto: DirectionCrypto option
    WriteCrypto: DirectionCrypto option
}

module TransportState =
    let create serverVersion = {
        ClientVersion = None
        ServerVersion = serverVersion
        EncryptionEnabled = false
        ClientToServerSequence = 0u
        ServerToClientSequence = 0u
        Keys = None
        ClientToServerIV = None
        ServerToClientIV = None
        Role = Server
        ReadCrypto = None
        WriteCrypto = None
    }

    let createClient clientVersion = {
        ClientVersion = Some clientVersion
        ServerVersion = ""
        EncryptionEnabled = false
        ClientToServerSequence = 0u
        ServerToClientSequence = 0u
        Keys = None
        ClientToServerIV = None
        ServerToClientIV = None
        Role = Client
        ReadCrypto = None
        WriteCrypto = None
    }

module Transport =

    // Role-aware key selection: which keys to use for reading vs writing
    // Server reads client-to-server, writes server-to-client
    // Client reads server-to-client, writes client-to-server
    let private getReadKeys (state: TransportState) =
        match state.Role, state.Keys with
        | Server, Some keys -> Some (state.ClientToServerSequence, state.ClientToServerIV, keys.ClientToServerEncryptionKey, keys.ClientToServerMacKey)
        | Client, Some keys -> Some (state.ServerToClientSequence, state.ServerToClientIV, keys.ServerToClientEncryptionKey, keys.ServerToClientMacKey)
        | _, _ -> None

    let private updateReadState (state: TransportState) (newSeq: uint32) (newIv: byte[] option) =
        match state.Role with
        | Server -> { state with ClientToServerSequence = newSeq; ClientToServerIV = newIv |> Option.orElse state.ClientToServerIV }
        | Client -> { state with ServerToClientSequence = newSeq; ServerToClientIV = newIv |> Option.orElse state.ServerToClientIV }

    let private getWriteKeys (state: TransportState) =
        match state.Role, state.Keys with
        | Server, Some keys -> Some (state.ServerToClientSequence, state.ServerToClientIV, keys.ServerToClientEncryptionKey, keys.ServerToClientMacKey)
        | Client, Some keys -> Some (state.ClientToServerSequence, state.ClientToServerIV, keys.ClientToServerEncryptionKey, keys.ClientToServerMacKey)
        | _, _ -> None

    let private updateWriteState (state: TransportState) (newSeq: uint32) (newIv: byte[] option) =
        match state.Role with
        | Server -> { state with ServerToClientSequence = newSeq; ServerToClientIV = newIv |> Option.orElse state.ServerToClientIV }
        | Client -> { state with ClientToServerSequence = newSeq; ClientToServerIV = newIv |> Option.orElse state.ClientToServerIV }

    let private readExactIntoAsync (stream: NetworkStream) (buffer: byte[]) (offset: int) (count: int) = async {
        let! cancellationToken = Async.CancellationToken
        let mutable totalRead = 0
        while totalRead < count do
            let! bytesRead = stream.ReadAsync(buffer.AsMemory(offset + totalRead, count - totalRead), cancellationToken).AsTask() |> Async.AwaitTask
            if bytesRead = 0 then
                raise (EndOfStreamException "Connection closed while reading SSH packet")
            totalRead <- totalRead + bytesRead
    }

    /// Buffered line reader using SocketFlags.Peek + exact-length ReadAsync so
    /// banner lines are read in 1-2 syscalls instead of 1-byte reads without
    /// consuming any pipelined binary SSH_MSG_KEXINIT bytes after '\n'.
    let private readLineAsync (stream: NetworkStream) = async {
        let! cancellationToken = Async.CancellationToken
        let lineBuf = Array.zeroCreate<byte> 256
        let mutable lineLen = 0
        let mutable finished = false
        let mutable result : string option = None
        let peekBuf = Array.zeroCreate<byte> 256

        while not finished do
            let maxWanted = 256 - lineLen
            if maxWanted <= 0 then
                finished <- true
                result <- None
            else
                let! peeked =
                    async {
                        try
                            let! n = stream.Socket.ReceiveAsync(peekBuf.AsMemory(0, maxWanted), SocketFlags.Peek, cancellationToken).AsTask() |> Async.AwaitTask
                            return n
                        with _ ->
                            return -1
                    }
                if peeked = 0 then
                    finished <- true
                    result <- None
                elif peeked > 0 then
                    let mutable nlIdx = -1
                    let mutable i = 0
                    while nlIdx < 0 && i < peeked do
                        if peekBuf.[i] = 10uy then nlIdx <- i
                        i <- i + 1
                    let toConsume = if nlIdx >= 0 then nlIdx + 1 else peeked
                    let mutable got = 0
                    while got < toConsume do
                        let! r = stream.ReadAsync(lineBuf.AsMemory(lineLen + got, toConsume - got), cancellationToken).AsTask() |> Async.AwaitTask
                        if r = 0 then
                            got <- toConsume
                            finished <- true
                            result <- None
                        else
                            got <- got + r
                    if not finished then
                        if nlIdx >= 0 then
                            let mutable endLen = lineLen + nlIdx
                            if endLen > 0 && lineBuf.[endLen - 1] = 13uy then
                                endLen <- endLen - 1
                            finished <- true
                            result <- Some (Encoding.ASCII.GetString(lineBuf, 0, endLen))
                        else
                            lineLen <- lineLen + toConsume
                            if lineLen > 255 then
                                finished <- true
                                result <- None
                else
                    // Fallback single-byte read if Socket.Peek is unavailable.
                    let! r = stream.ReadAsync(lineBuf.AsMemory(lineLen, 1), cancellationToken).AsTask() |> Async.AwaitTask
                    if r = 0 then
                        finished <- true
                        result <- None
                    else
                        let b = lineBuf.[lineLen]
                        if b = 10uy then
                            let mutable endLen = lineLen
                            if endLen > 0 && lineBuf.[endLen - 1] = 13uy then
                                endLen <- endLen - 1
                            finished <- true
                            result <- Some (Encoding.ASCII.GetString(lineBuf, 0, endLen))
                        else
                            lineLen <- lineLen + 1
                            if lineLen > 255 then
                                finished <- true
                                result <- None
        return result
    }

    let private readSshVersion (stream: NetworkStream) = async {
        let rec readVersion () = async {
            let! lineOpt = readLineAsync stream
            match lineOpt with
            | None -> return Error (ProtocolError "Failed to read SSH version")
            | Some line ->
                if line.StartsWith("SSH-") then
                    if line.StartsWith("SSH-2.0-") || line.StartsWith("SSH-1.99-") then
                        return Ok line
                    else
                        return Error (ProtocolError $"Unsupported SSH version: {line}")
                else
                    return! readVersion ()
        }
        return! readVersion ()
    }

    let private sendVersion (stream: NetworkStream) (version: string) = async {
        let versionLine = version + "\r\n"
        let versionBytes = Encoding.ASCII.GetBytes(versionLine)
        let! cancellationToken = Async.CancellationToken
        do! stream.WriteAsync(versionBytes.AsMemory(), cancellationToken).AsTask() |> Async.AwaitTask
    }

    /// Server-side version exchange: send server version, read client version
    let exchangeVersions (stream: NetworkStream) (serverVersion: string) = async {
        do! sendVersion stream serverVersion
        return! readSshVersion stream
    }

    /// Client-side version exchange: read server version, send client version
    let exchangeVersionsAsClient (stream: NetworkStream) (clientVersion: string) = async {
        let! serverVersionResult = readSshVersion stream
        match serverVersionResult with
        | Error e -> return Error e
        | Ok serverVersion ->
            do! sendVersion stream clientVersion
            return Ok serverVersion
    }

    let private readExactAsync (stream: NetworkStream) (count: int) = async {
        let buffer = Array.zeroCreate<byte> count
        do! readExactIntoAsync stream buffer 0 count
        return buffer
    }

    let private validPacketLength blockSize length =
        length <= Constants.MaxReceivePacketLength
        && length >= uint32 (max 16 blockSize - 4)
        && (uint64 length + 4UL) % uint64 blockSize = 0UL

    let private getOrCreateReadCrypto (state: TransportState) (encKey: byte[]) (macKey: byte[]) =
        match state.ReadCrypto with
        | Some dc when dc.KeyMatches(encKey, macKey) -> dc
        | _ -> DirectionCrypto(encKey, macKey)

    let private getOrCreateWriteCrypto (state: TransportState) (encKey: byte[]) (macKey: byte[]) =
        match state.WriteCrypto with
        | Some dc when dc.KeyMatches(encKey, macKey) -> dc
        | _ -> DirectionCrypto(encKey, macKey)

    let private readPacketCore (stream: NetworkStream) (state: TransportState) = async {
        if not state.EncryptionEnabled then
            // Unencrypted packet
            let! lengthBytes = readExactAsync stream 4
            let length = Packet.readUint32 lengthBytes 0
            if not (validPacketLength 8 length) then
                return Error (ProtocolError $"Invalid packet length: {length}")
            else
                let packetLength = int length
                let! packetData = readExactAsync stream packetLength
                let paddingLength = int packetData.[0]
                let payloadLength = packetLength - paddingLength - 1

                if payloadLength < 1 || paddingLength < 4 then
                    return Error (ProtocolError "Invalid packet padding or empty payload")
                else
                    let payload = Array.zeroCreate<byte> payloadLength
                    Buffer.BlockCopy(packetData, 1, payload, 0, payloadLength)
                    let readSeq =
                        match state.Role with
                        | Server -> state.ClientToServerSequence
                        | Client -> state.ServerToClientSequence
                    let newState = updateReadState state (readSeq + 1u) None
                    return Ok (payload, newState)
        else
            match getReadKeys state with
            | Some (readSeq, Some iv, encKey, macKey) ->
                // Encrypted packet: cached AES-256-CTR cipher + incremental HMAC + single reusable buffer.
                // Zero per-block Aes.Create(), in-place decrypt, zero Array.append copies.
                let blockSize = Constants.BlockSize
                let dc = getOrCreateReadCrypto state encKey macKey
                let firstBuf = dc.EnsureBuffer(blockSize)
                do! readExactIntoAsync stream firstBuf 0 blockSize

                let currentIv = Array.copy iv
                dc.Cipher.TransformInPlace(currentIv, firstBuf, 0, blockSize)

                let length = Packet.readUint32 firstBuf 0
                if not (validPacketLength blockSize length) then
                    CryptographicOperations.ZeroMemory(Span<byte>(firstBuf, 0, blockSize))
                    return Error (ProtocolError $"Invalid encrypted packet length: {length}")
                else
                    let packetLength = int length
                    let totalEncryptedLength = 4 + packetLength
                    let remainingEncrypted = totalEncryptedLength - blockSize
                    let totalWithMac = totalEncryptedLength + Constants.MacLength

                    // Ensure packet buffer can hold the full packet + MAC, preserving decrypted first block.
                    let pktBuf =
                        if firstBuf.Length >= totalWithMac then firstBuf
                        else
                            let savedFirst = Array.zeroCreate<byte> blockSize
                            Buffer.BlockCopy(firstBuf, 0, savedFirst, 0, blockSize)
                            let grown = dc.EnsureBuffer(totalWithMac)
                            Buffer.BlockCopy(savedFirst, 0, grown, 0, blockSize)
                            CryptographicOperations.ZeroMemory(Span<byte>(savedFirst))
                            grown

                    // Read remaining ciphertext + MAC in a single receive pass straight into pktBuf.
                    do! readExactIntoAsync stream pktBuf blockSize (remainingEncrypted + Constants.MacLength)

                    // Decrypt remaining blocks in-place using the cached AES cipher (0 Aes.Create calls).
                    if remainingEncrypted > 0 then
                        dc.Cipher.TransformInPlace(currentIv, pktBuf, blockSize, remainingEncrypted)

                    // Verify MAC directly over pktBuf[0..totalEncryptedLength-1] with zero Array.append.
                    let macOk =
                        dc.Hmac.VerifyPacketMac(
                            readSeq,
                            pktBuf,
                            0,
                            totalEncryptedLength,
                            ReadOnlySpan<byte>(pktBuf, totalEncryptedLength, Constants.MacLength))

                    if not macOk then
                        CryptographicOperations.ZeroMemory(Span<byte>(pktBuf, 0, totalWithMac))
                        return Error (ProtocolError "MAC verification failed")
                    else
                        let paddingLength = int pktBuf.[4]
                        let payloadLength = packetLength - paddingLength - 1
                        if paddingLength < 4 || payloadLength < 1 then
                            CryptographicOperations.ZeroMemory(Span<byte>(pktBuf, 0, totalWithMac))
                            return Error (ProtocolError "Invalid encrypted packet padding or empty payload")
                        else
                            let payload = Array.zeroCreate<byte> payloadLength
                            Buffer.BlockCopy(pktBuf, 5, payload, 0, payloadLength)
                            CryptographicOperations.ZeroMemory(Span<byte>(pktBuf, 0, totalWithMac))
                            let newState = updateReadState { state with ReadCrypto = Some dc } (readSeq + 1u) (Some currentIv)
                            return Ok (payload, newState)
            | _ ->
                return Error (ProtocolError "Encryption enabled but no keys available")
    }

    /// Return structured errors for malformed packets and closed connections.
    /// Ambient async cancellation propagates to network reads without conversion.
    let readPacket (stream: NetworkStream) (state: TransportState) = async {
        try
            return! readPacketCore stream state
        with
        | :? EndOfStreamException as ex -> return Error (ConnectionError ex.Message)
        | :? IOException as ex -> return Error (ConnectionError ex.Message)
        | :? ObjectDisposedException as ex -> return Error (ConnectionError ex.Message)
        | :? SocketException as ex -> return Error (ConnectionError ex.Message)
        | :? ArgumentException as ex -> return Error (CryptoError ex.Message)
    }

    let private writePacketCore (stream: NetworkStream) (state: TransportState) (payload: byte[]) = async {
        if not state.EncryptionEnabled then
            let packet = Packet.buildPacket payload 8
            let! cancellationToken = Async.CancellationToken
            do! stream.WriteAsync(packet.AsMemory(), cancellationToken).AsTask() |> Async.AwaitTask
            let writeSeq =
                match state.Role with
                | Server -> state.ServerToClientSequence
                | Client -> state.ClientToServerSequence
            return Ok (updateWriteState state (writeSeq + 1u) None)
        else
            match getWriteKeys state with
            | Some (writeSeq, Some iv, encKey, macKey) ->
                if payload.Length = 0 then
                    return Error (ProtocolError "SSH packet payload must not be empty")
                else
                    let blockSize = Constants.BlockSize
                    let minPadding = 4
                    let unpaddedLength = 5 + payload.Length
                    let remainder = unpaddedLength % blockSize
                    let mutable paddingLength = if remainder = 0 then 0 else blockSize - remainder
                    if paddingLength < minPadding then
                        paddingLength <- paddingLength + blockSize
                    let packetLength = 1 + payload.Length + paddingLength
                    if uint32 packetLength > Constants.MaxSendPacketLength then
                        return Error (ProtocolError $"SSH packet length {packetLength} exceeds maximum {Constants.MaxSendPacketLength}")
                    else
                        let totalPlain = 4 + packetLength
                        let totalWire = totalPlain + Constants.MacLength
                        let dc = getOrCreateWriteCrypto state encKey macKey
                        let pktBuf = dc.EnsureBuffer(totalWire)

                        // Build wire packet directly in pktBuf (1 payload copy total, zero Array.append).
                        pktBuf.[0] <- byte (packetLength >>> 24)
                        pktBuf.[1] <- byte (packetLength >>> 16)
                        pktBuf.[2] <- byte (packetLength >>> 8)
                        pktBuf.[3] <- byte packetLength
                        pktBuf.[4] <- byte paddingLength
                        Buffer.BlockCopy(payload, 0, pktBuf, 5, payload.Length)
                        RandomNumberGenerator.Fill(Span<byte>(pktBuf, 5 + payload.Length, paddingLength))

                        // SSH encrypt-and-MAC: compute MAC directly into pktBuf[totalPlain..totalWire-1].
                        dc.Hmac.ComputePacketMac(writeSeq, pktBuf, 0, totalPlain, pktBuf, totalPlain)

                        // Encrypt packet in-place using cached AES-256-CTR cipher (0 Aes.Create calls).
                        let newIv = Array.copy iv
                        dc.Cipher.TransformInPlace(newIv, pktBuf, 0, totalPlain)

                        let! cancellationToken = Async.CancellationToken
                        do! stream.WriteAsync(pktBuf.AsMemory(0, totalWire), cancellationToken).AsTask() |> Async.AwaitTask

                        return Ok (updateWriteState { state with WriteCrypto = Some dc } (writeSeq + 1u) (Some newIv))
            | _ ->
                return Error (ProtocolError "Encryption enabled but no keys available")
    }

    /// Reject invalid outbound packet sizes and padding as protocol errors.
    let writePacket (stream: NetworkStream) (state: TransportState) (payload: byte[]) = async {
        try
            return! writePacketCore stream state payload
        with :? ArgumentException as ex ->
            return Error (ProtocolError ex.Message)
    }

    /// Copy only the outbound cursors from `outcome` onto `onto`.
    ///
    /// A wire operation advances one direction. Publishing the whole state it
    /// derived would also republish the peer direction as it was when the
    /// operation started, discarding any packet the other actor read in the
    /// meantime, so each direction is merged on its own.
    let adoptWriteCursors (onto: TransportState) (outcome: TransportState) =
        match onto.Role with
        | Server ->
            { onto with
                ServerToClientSequence = outcome.ServerToClientSequence
                ServerToClientIV = outcome.ServerToClientIV }
        | Client ->
            { onto with
                ClientToServerSequence = outcome.ClientToServerSequence
                ClientToServerIV = outcome.ClientToServerIV }

    /// Copy only the inbound cursors from `outcome` onto `onto`.
    let adoptReadCursors (onto: TransportState) (outcome: TransportState) =
        match onto.Role with
        | Server ->
            { onto with
                ClientToServerSequence = outcome.ClientToServerSequence
                ClientToServerIV = outcome.ClientToServerIV }
        | Client ->
            { onto with
                ServerToClientSequence = outcome.ServerToClientSequence
                ServerToClientIV = outcome.ServerToClientIV }

    let sendMessage (stream: NetworkStream) (state: TransportState) (msg: SshMessage) = async {
        let payload = Packet.buildMessagePayload msg
        return! writePacket stream state payload
    }

    /// Receive a message and its exact wire payload, including the message-type byte.
    /// Malformed message fields return ProtocolError rather than escaping the transport.
    let receiveMessageWithPayload (stream: NetworkStream) (state: TransportState)
        : Async<SshResult<SshMessage * byte[] * TransportState>> = async {
        let! result = readPacket stream state
        match result with
        | Error error -> return Error error
        | Ok (payload, newState) ->
            try
                return Ok (Packet.parseMessage payload, payload, newState)
            with :? ArgumentException as ex ->
                return Error (ProtocolError ex.Message)
    }

    let receiveMessage (stream: NetworkStream) (state: TransportState) = async {
        let! result = receiveMessageWithPayload stream state
        return result |> Result.map (fun (message, _, newState) -> message, newState)
    }

    let enableEncryption (state: TransportState) (keys: DerivedKeys) =
        let readCrypto, writeCrypto =
            match state.Role with
            | Server ->
                Some (DirectionCrypto(keys.ClientToServerEncryptionKey, keys.ClientToServerMacKey)),
                Some (DirectionCrypto(keys.ServerToClientEncryptionKey, keys.ServerToClientMacKey))
            | Client ->
                Some (DirectionCrypto(keys.ServerToClientEncryptionKey, keys.ServerToClientMacKey)),
                Some (DirectionCrypto(keys.ClientToServerEncryptionKey, keys.ClientToServerMacKey))
        {
            state with
                EncryptionEnabled = true
                Keys = Some keys
                ClientToServerIV = Some keys.ClientToServerIV
                ServerToClientIV = Some keys.ServerToClientIV
                ReadCrypto = readCrypto
                WriteCrypto = writeCrypto
        }
