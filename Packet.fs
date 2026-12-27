namespace Rbt.Ssh

open System
#if !RBT
open System.IO
open System.Text
#endif

module Packet =

#if RBT
    let private utf8Encode (s: string) : byte[] =
        let buf = Array.zeroCreate<byte> (s.Length * 4)
        let mutable n = 0
        let mutable i = 0
        while i < s.Length do
            let c = int s.[i]
            let mutable cp = c
            if c >= 0xD800 && c < 0xDC00 && i + 1 < s.Length then
                let lo = int s.[i + 1]
                if lo >= 0xDC00 && lo < 0xE000 then
                    cp <- 0x10000 + ((c - 0xD800) <<< 10) + (lo - 0xDC00)
                    i <- i + 1
                else
                    cp <- 0xFFFD
            elif c >= 0xD800 && c < 0xE000 then
                cp <- 0xFFFD
            if cp < 0x80 then
                buf.[n] <- byte cp
                n <- n + 1
            elif cp < 0x800 then
                buf.[n] <- byte (0xC0 ||| (cp >>> 6))
                buf.[n + 1] <- byte (0x80 ||| (cp &&& 0x3F))
                n <- n + 2
            elif cp < 0x10000 then
                buf.[n] <- byte (0xE0 ||| (cp >>> 12))
                buf.[n + 1] <- byte (0x80 ||| ((cp >>> 6) &&& 0x3F))
                buf.[n + 2] <- byte (0x80 ||| (cp &&& 0x3F))
                n <- n + 3
            else
                buf.[n] <- byte (0xF0 ||| (cp >>> 18))
                buf.[n + 1] <- byte (0x80 ||| ((cp >>> 12) &&& 0x3F))
                buf.[n + 2] <- byte (0x80 ||| ((cp >>> 6) &&& 0x3F))
                buf.[n + 3] <- byte (0x80 ||| (cp &&& 0x3F))
                n <- n + 4
            i <- i + 1
        if n = buf.Length then buf
        else
            let out = Array.zeroCreate<byte> n
            for j = 0 to n - 1 do out.[j] <- buf.[j]
            out

    let private utf8Decode (data: byte[]) (offset: int) (length: int) : string =
        if length <= 0 then ""
        else
            let chars = Array.zeroCreate<char> (length * 2)
            let mutable n = 0
            let mutable i = offset
            let endOff = offset + length
            while i < endOff do
                let b0 = int data.[i]
                if b0 < 0x80 then
                    chars.[n] <- char b0
                    n <- n + 1
                    i <- i + 1
                elif (b0 &&& 0xE0) = 0xC0 && i + 1 < endOff then
                    let b1 = int data.[i + 1]
                    if (b1 &&& 0xC0) = 0x80 then
                        let cp = ((b0 &&& 0x1F) <<< 6) ||| (b1 &&& 0x3F)
                        chars.[n] <- char (if cp >= 0x80 then cp else 0xFFFD)
                        i <- i + 2
                    else
                        chars.[n] <- char 0xFFFD
                        i <- i + 1
                    n <- n + 1
                elif (b0 &&& 0xF0) = 0xE0 && i + 2 < endOff then
                    let b1 = int data.[i + 1]
                    let b2 = int data.[i + 2]
                    if (b1 &&& 0xC0) = 0x80 && (b2 &&& 0xC0) = 0x80 then
                        let cp = ((b0 &&& 0x0F) <<< 12) ||| ((b1 &&& 0x3F) <<< 6) ||| (b2 &&& 0x3F)
                        let valid = cp >= 0x800 && not (cp >= 0xD800 && cp < 0xE000)
                        chars.[n] <- char (if valid then cp else 0xFFFD)
                        i <- i + 3
                    else
                        chars.[n] <- char 0xFFFD
                        i <- i + 1
                    n <- n + 1
                elif (b0 &&& 0xF8) = 0xF0 && i + 3 < endOff then
                    let b1 = int data.[i + 1]
                    let b2 = int data.[i + 2]
                    let b3 = int data.[i + 3]
                    if (b1 &&& 0xC0) = 0x80 && (b2 &&& 0xC0) = 0x80 && (b3 &&& 0xC0) = 0x80 then
                        let cp = ((b0 &&& 0x07) <<< 18) ||| ((b1 &&& 0x3F) <<< 12) ||| ((b2 &&& 0x3F) <<< 6) ||| (b3 &&& 0x3F)
                        if cp >= 0x10000 && cp <= 0x10FFFF then
                            let u = cp - 0x10000
                            chars.[n] <- char (0xD800 + (u >>> 10))
                            chars.[n + 1] <- char (0xDC00 + (u &&& 0x3FF))
                            n <- n + 2
                        else
                            chars.[n] <- char 0xFFFD
                            n <- n + 1
                        i <- i + 4
                    else
                        chars.[n] <- char 0xFFFD
                        n <- n + 1
                        i <- i + 1
                else
                    chars.[n] <- char 0xFFFD
                    n <- n + 1
                    i <- i + 1
            if n = chars.Length then String(chars)
            else
                let out = Array.zeroCreate<char> n
                for j = 0 to n - 1 do out.[j] <- chars.[j]
                String(out)

    let private splitComma (str: string) : string list =
        if str.Length = 0 then []
        else
            let mutable parts : string list = []
            let mutable start = 0
            for i = 0 to str.Length - 1 do
                if str.[i] = ',' then
                    parts <- str.Substring(start, i - start) :: parts
                    start <- i + 1
            parts <- str.Substring(start, str.Length - start) :: parts
            List.rev parts

    let private joinComma (names: string list) : string =
        let mutable out = ""
        let mutable first = true
        for s in names do
            if first then
                out <- s
                first <- false
            else
                out <- out + "," + s
        out
#endif

    /// Read helpers throw ArgumentException for malformed or truncated SSH data.
    /// Offsets and length prefixes are checked before arithmetic or allocation.
    let private requireRange (data: byte[]) (offset: int) (length: int) =
#if RBT
        if offset < 0 || length < 0 || offset > data.Length || length > data.Length - offset then
            invalidArg "data" "Truncated or invalid SSH field"
#else
        if isNull data || offset < 0 || length < 0 || offset > data.Length || length > data.Length - offset then
            invalidArg "data" "Truncated or invalid SSH field"
#endif


    // Read a uint32 from a byte array at offset (big-endian)
    let readUint32 (data: byte[]) (offset: int) =
        requireRange data offset 4
        (uint32 data.[offset] <<< 24)
        ||| (uint32 data.[offset + 1] <<< 16)
        ||| (uint32 data.[offset + 2] <<< 8)
        ||| uint32 data.[offset + 3]

    let private readFieldLength (data: byte[]) (offset: int) =
        requireRange data offset 4
        let size = readUint32 data offset
        let start = offset + 4
        if uint64 size > uint64 (data.Length - start) then
            invalidArg "data" "SSH field length exceeds remaining data"
        start, int size

    // Read a byte from a byte array at offset
    let readByte (data: byte[]) (offset: int) =
        requireRange data offset 1
        data.[offset]

    // Read an SSH string (uint32 length + data)
    let readString (data: byte[]) (offset: int) =
        let start, length = readFieldLength data offset
#if RBT
        (utf8Decode data start length, start + length)
#else
        (Encoding.UTF8.GetString(data, start, length), start + length)
#endif

    // Read raw bytes with length prefix
    let readBytes (data: byte[]) (offset: int) =
        let start, length = readFieldLength data offset
        (data.[start .. start + length - 1], start + length)

    // Read a boolean
    let readBool (data: byte[]) (offset: int) =
        (readByte data offset <> 0uy, offset + 1)

    // Read a name-list (comma-separated strings)
    let readNameList (data: byte[]) (offset: int) =
        let (str, newOffset) = readString data offset
        let names =
#if RBT
            splitComma str
#else
            if String.IsNullOrEmpty(str) then []
            else str.Split(',') |> Array.toList
#endif
        (names, newOffset)

    // Read an mpint (SSH multiprecision integer)
    let readMpint (data: byte[]) (offset: int) =
        let bytes, next = readBytes data offset
        if bytes.Length = 0 then ([| 0uy |], next) else (bytes, next)

    // Write a uint32 to big-endian bytes
    let writeUint32 (value: uint32) =
#if RBT
        [| byte (value >>> 24); byte (value >>> 16); byte (value >>> 8); byte value |]
#else
        let bytes = BitConverter.GetBytes(value)
        if BitConverter.IsLittleEndian then
            Array.Reverse(bytes)
        bytes
#endif

    // Write an SSH string
    let writeString (str: string) =
#if RBT
        let bytes = utf8Encode str
#else
        let bytes = Encoding.UTF8.GetBytes(str)
#endif
        Array.append (writeUint32 (uint32 bytes.Length)) bytes

    // Write raw bytes with length prefix
    let writeBytes (data: byte[]) =
        Array.append (writeUint32 (uint32 data.Length)) data

    // Write a boolean
    let writeBool (value: bool) =
        [| if value then 1uy else 0uy |]

    // Write a name-list
    let writeNameList (names: string list) =
#if RBT
        writeString (joinComma names)
#else
        writeString (String.concat "," names)
#endif

    // Write an mpint
    let writeMpint (value: byte[]) =
        // Remove leading zeros
        let mutable startIdx = 0
        while startIdx < value.Length - 1 && value.[startIdx] = 0uy do
            startIdx <- startIdx + 1
        let trimmed = value.[startIdx..]
        // Add leading zero if MSB is set (to ensure positive)
        let needsPadding = trimmed.Length > 0 && (trimmed.[0] &&& 0x80uy) <> 0uy
        let mpint = if needsPadding then Array.append [| 0uy |] trimmed else trimmed
        Array.append (writeUint32 (uint32 mpint.Length)) mpint

    /// Build an aligned SSH packet. Invalid payload, block size, or packet length
    /// throws ArgumentException (writePacket converts it to ProtocolError).
    let buildPacket (payload: byte[]) (blockSize: int) =
#if RBT
        if payload.Length = 0 then
            invalidArg "payload" "SSH payload must contain a message type"
#else
        if isNull payload || payload.Length = 0 then
            invalidArg "payload" "SSH payload must contain a message type"
#endif
        if blockSize < 8 || blockSize > 128 then
            invalidArg "blockSize" "Invalid SSH block size"
        // RFC 4253: The total length of (packet_length || padding_length || payload || padding)
        // must be a multiple of the cipher block size or 8, whichever is larger.
        // packet_length field itself (4 bytes) is included in alignment calculation.
        // Padding must be 4-255 bytes.
        let minPadding = 4

        // Total packet on wire = 4 (packet_length) + 1 (padding_length) + payload + padding
        // This total must be a multiple of blockSize
        let baseSize = int64 payload.Length + 9L
        let remainder = int (baseSize % int64 blockSize)
        let paddingLength =
            if remainder = 0 then minPadding
            else minPadding + (blockSize - remainder)

        // Ensure minimum packet size of 16 bytes (including packet_length field)
        let paddingLength =
            if baseSize + int64 (paddingLength - minPadding) < 16L then
                paddingLength + blockSize
            else
                paddingLength

        let packetLength = baseSize + int64 (paddingLength - minPadding) - 4L
        if paddingLength > 255 || packetLength > int64 Constants.MaxSendPacketLength then
            invalidArg "payload" "SSH packet exceeds permitted padding or packet length"
        let padding = Crypto.randomBytes paddingLength

        Array.concat [|
            writeUint32 (uint32 packetLength)
            [| byte paddingLength |]
            payload
            padding
        |]

    /// Parse one complete SSH message. Malformed, truncated, or trailing fields
    /// throw ArgumentException; receiveMessage converts this to ProtocolError.
    /// Unknown message types retain their opaque payload.
    let parseMessage (payload: byte[]) : SshMessage =
        requireRange payload 0 1
        let msgType = payload.[0]
        let data = payload.[1..]
        let mutable consumed = 0
        let readUint32Original = readUint32
        let readStringOriginal = readString
        let readBytesOriginal = readBytes
        let readBoolOriginal = readBool
        let readNameListOriginal = readNameList
        let readUint32 data offset =
            let value = readUint32Original data offset
            consumed <- max consumed (offset + 4)
            value
        let readString data offset =
            let value, next = readStringOriginal data offset
            consumed <- max consumed next
            value, next
        let readBytes data offset =
            let value, next = readBytesOriginal data offset
            consumed <- max consumed next
            value, next
        let readBool data offset =
            let value, next = readBoolOriginal data offset
            consumed <- max consumed next
            value, next
        let readNameList data offset =
            let value, next = readNameListOriginal data offset
            consumed <- max consumed next
            value, next

        let message =
            match msgType with
            | MessageTypes.SSH_MSG_DISCONNECT ->
                let reason = readUint32 data 0
                let (description, offset1) = readString data 4
                let (language, _) = readString data offset1
                Disconnect(reason, description, language)

            | MessageTypes.SSH_MSG_IGNORE ->
                let (ignoreData, _) = readBytes data 0
                Ignore(ignoreData)

            | MessageTypes.SSH_MSG_UNIMPLEMENTED ->
                let seqNum = readUint32 data 0
                Unimplemented(seqNum)

            | MessageTypes.SSH_MSG_DEBUG ->
                let (alwaysDisplay, offset1) = readBool data 0
                let (message, offset2) = readString data offset1
                let (language, _) = readString data offset2
                Debug(alwaysDisplay, message, language)

            | MessageTypes.SSH_MSG_SERVICE_REQUEST ->
                let (serviceName, _) = readString data 0
                ServiceRequest(serviceName)

            | MessageTypes.SSH_MSG_SERVICE_ACCEPT ->
                let (serviceName, _) = readString data 0
                ServiceAccept(serviceName)

            | MessageTypes.SSH_MSG_KEXINIT ->
                requireRange data 0 16
                let cookie = data.[0..15]
                let (kexAlgorithms, offset1) = readNameList data 16
                let (serverHostKeyAlgorithms, offset2) = readNameList data offset1
                let (encryptionClientToServer, offset3) = readNameList data offset2
                let (encryptionServerToClient, offset4) = readNameList data offset3
                let (macClientToServer, offset5) = readNameList data offset4
                let (macServerToClient, offset6) = readNameList data offset5
                let (compressionClientToServer, offset7) = readNameList data offset6
                let (compressionServerToClient, offset8) = readNameList data offset7
                let (languagesClientToServer, offset9) = readNameList data offset8
                let (languagesServerToClient, offset10) = readNameList data offset9
                let (firstKexPacketFollows, offset11) = readBool data offset10
                if readUint32 data offset11 <> 0u then
                    invalidArg "payload" "Nonzero KEXINIT reserved field"
                KexInit(cookie, kexAlgorithms, serverHostKeyAlgorithms,
                        encryptionClientToServer, encryptionServerToClient,
                        macClientToServer, macServerToClient,
                        compressionClientToServer, compressionServerToClient,
                        languagesClientToServer, languagesServerToClient,
                        firstKexPacketFollows)

            | MessageTypes.SSH_MSG_NEWKEYS ->
                NewKeys

            | MessageTypes.SSH_MSG_KEX_ECDH_INIT ->
                let (clientPublicKey, _) = readBytes data 0
                KexEcdhInit(clientPublicKey)

            | MessageTypes.SSH_MSG_KEX_ECDH_REPLY ->
                let (hostKey, offset1) = readBytes data 0
                let (serverPublicKey, offset2) = readBytes data offset1
                let (signature, _) = readBytes data offset2
                KexEcdhReply(hostKey, serverPublicKey, signature)

            | MessageTypes.SSH_MSG_USERAUTH_REQUEST ->
                let (userName, offset1) = readString data 0
                let (serviceName, offset2) = readString data offset1
                let (methodName, offset3) = readString data offset2
                let methodData =
                    match methodName with
                    | "none" -> AuthMethodData.NoAuth
                    | "password" ->
                        let (changedPassword, offset4) = readBool data offset3
                        if changedPassword then invalidArg "payload" "Unsupported password change request"
                        let (password, _) = readString data offset4
                        Password(password)
                    | "publickey" ->
                        let (hasSignature, offset4) = readBool data offset3
                        let (algorithmName, offset5) = readString data offset4
                        let (publicKeyBlob, offset6) = readBytes data offset5
                        if hasSignature then
                            let (signature, _) = readBytes data offset6
                            PublicKey(algorithmName, publicKeyBlob, Some signature)
                        else
                            PublicKey(algorithmName, publicKeyBlob, None)
                    | "hostbased" ->
                        let (algorithmName, offset4) = readString data offset3
                        let (publicKeyBlob, offset5) = readBytes data offset4
                        let (clientHostName, offset6) = readString data offset5
                        let (clientUserName, offset7) = readString data offset6
                        let (signature, _) = readBytes data offset7
                        HostBased(algorithmName, publicKeyBlob, clientHostName, clientUserName, signature)
                    | _ ->
                        consumed <- data.Length // Unknown auth method fields are opaque.
                        AuthMethodData.NoAuth
                UserAuthRequest(userName, serviceName, methodName, methodData)

            | MessageTypes.SSH_MSG_USERAUTH_FAILURE ->
                let (authMethods, offset1) = readNameList data 0
                let (partialSuccess, _) = readBool data offset1
                UserAuthFailure(authMethods, partialSuccess)

            | MessageTypes.SSH_MSG_USERAUTH_SUCCESS ->
                UserAuthSuccess

            | MessageTypes.SSH_MSG_USERAUTH_BANNER ->
                let (message, offset1) = readString data 0
                let (language, _) = readString data offset1
                UserAuthBanner(message, language)

            | MessageTypes.SSH_MSG_USERAUTH_PK_OK ->
                let (algorithmName, offset1) = readString data 0
                let (publicKeyBlob, _) = readBytes data offset1
                UserAuthPkOk(algorithmName, publicKeyBlob)

            | MessageTypes.SSH_MSG_GLOBAL_REQUEST ->
                let (requestName, offset1) = readString data 0
                let (wantReply, offset2) = readBool data offset1
                let requestData = data.[offset2..]
                consumed <- data.Length
                GlobalRequest(requestName, wantReply, requestData)

            | MessageTypes.SSH_MSG_REQUEST_SUCCESS ->
                consumed <- data.Length
                RequestSuccess(data)

            | MessageTypes.SSH_MSG_REQUEST_FAILURE ->
                RequestFailure

            | MessageTypes.SSH_MSG_CHANNEL_OPEN ->
                let (channelType, offset1) = readString data 0
                let senderChannel = readUint32 data offset1
                let initialWindowSize = readUint32 data (offset1 + 4)
                let maximumPacketSize = readUint32 data (offset1 + 8)
                let channelData = data.[offset1 + 12..]
                consumed <- data.Length
                ChannelOpen(channelType, senderChannel, initialWindowSize, maximumPacketSize, channelData)

            | MessageTypes.SSH_MSG_CHANNEL_OPEN_CONFIRMATION ->
                let recipientChannel = readUint32 data 0
                let senderChannel = readUint32 data 4
                let initialWindowSize = readUint32 data 8
                let maximumPacketSize = readUint32 data 12
                let channelData = data.[16..]
                consumed <- data.Length
                ChannelOpenConfirmation(recipientChannel, senderChannel, initialWindowSize, maximumPacketSize, channelData)

            | MessageTypes.SSH_MSG_CHANNEL_OPEN_FAILURE ->
                let recipientChannel = readUint32 data 0
                let reasonCode = readUint32 data 4
                let (description, offset1) = readString data 8
                let (language, _) = readString data offset1
                ChannelOpenFailure(recipientChannel, reasonCode, description, language)

            | MessageTypes.SSH_MSG_CHANNEL_WINDOW_ADJUST ->
                let recipientChannel = readUint32 data 0
                let bytesToAdd = readUint32 data 4
                ChannelWindowAdjust(recipientChannel, bytesToAdd)

            | MessageTypes.SSH_MSG_CHANNEL_DATA ->
                let recipientChannel = readUint32 data 0
                let (channelData, _) = readBytes data 4
                ChannelData(recipientChannel, channelData)

            | MessageTypes.SSH_MSG_CHANNEL_EXTENDED_DATA ->
                let recipientChannel = readUint32 data 0
                let dataTypeCode = readUint32 data 4
                let (channelData, _) = readBytes data 8
                ChannelExtendedData(recipientChannel, dataTypeCode, channelData)

            | MessageTypes.SSH_MSG_CHANNEL_EOF ->
                let recipientChannel = readUint32 data 0
                ChannelEof(recipientChannel)

            | MessageTypes.SSH_MSG_CHANNEL_CLOSE ->
                let recipientChannel = readUint32 data 0
                ChannelClose(recipientChannel)

            | MessageTypes.SSH_MSG_CHANNEL_REQUEST ->
                let recipientChannel = readUint32 data 0
                let (requestType, offset1) = readString data 4
                let (wantReply, offset2) = readBool data offset1
                let requestData = data.[offset2..]
                consumed <- data.Length
                ChannelRequest(recipientChannel, requestType, wantReply, requestData)

            | MessageTypes.SSH_MSG_CHANNEL_SUCCESS ->
                let recipientChannel = readUint32 data 0
                ChannelSuccess(recipientChannel)

            | MessageTypes.SSH_MSG_CHANNEL_FAILURE ->
                let recipientChannel = readUint32 data 0
                ChannelFailure(recipientChannel)

            | _ ->
                consumed <- data.Length
                RawMessage(msgType, data)
        if consumed <> data.Length then
            invalidArg "payload" "Unexpected trailing SSH message fields"
        message

    // Build message payload from SshMessage
    let buildMessagePayload (msg: SshMessage) : byte[] =
        match msg with
        | Disconnect(reason, description, language) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_DISCONNECT |]
                writeUint32 reason
                writeString description
                writeString language
            |]

        | Ignore(data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_IGNORE |]
                writeBytes data
            |]

        | Unimplemented(seqNum) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_UNIMPLEMENTED |]
                writeUint32 seqNum
            |]

        | Debug(alwaysDisplay, message, language) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_DEBUG |]
                writeBool alwaysDisplay
                writeString message
                writeString language
            |]

        | ServiceRequest(serviceName) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_SERVICE_REQUEST |]
                writeString serviceName
            |]

        | ServiceAccept(serviceName) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_SERVICE_ACCEPT |]
                writeString serviceName
            |]

        | KexInit(cookie, kexAlgorithms, serverHostKeyAlgorithms,
                  encryptionClientToServer, encryptionServerToClient,
                  macClientToServer, macServerToClient,
                  compressionClientToServer, compressionServerToClient,
                  languagesClientToServer, languagesServerToClient,
                  firstKexPacketFollows) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_KEXINIT |]
                cookie
                writeNameList kexAlgorithms
                writeNameList serverHostKeyAlgorithms
                writeNameList encryptionClientToServer
                writeNameList encryptionServerToClient
                writeNameList macClientToServer
                writeNameList macServerToClient
                writeNameList compressionClientToServer
                writeNameList compressionServerToClient
                writeNameList languagesClientToServer
                writeNameList languagesServerToClient
                writeBool firstKexPacketFollows
                writeUint32 0u  // reserved
            |]

        | NewKeys ->
            [| MessageTypes.SSH_MSG_NEWKEYS |]

        | KexEcdhInit(clientPublicKey) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_KEX_ECDH_INIT |]
                writeBytes clientPublicKey
            |]

        | KexEcdhReply(hostKey, serverPublicKey, signature) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_KEX_ECDH_REPLY |]
                writeBytes hostKey
                writeBytes serverPublicKey
                writeBytes signature
            |]

        | UserAuthRequest(userName, serviceName, methodName, methodData) ->
            let methodPayload =
                match methodData with
                | AuthMethodData.NoAuth -> [||]
                | Password(password) ->
                    Array.concat [| writeBool false; writeString password |]
                | PublicKey(algorithmName, publicKeyBlob, signature) ->
                    match signature with
                    | Some sigBytes ->
                        Array.concat [|
                            writeBool true
                            writeString algorithmName
                            writeBytes publicKeyBlob
                            writeBytes sigBytes
                        |]
                    | None ->
                        Array.concat [|
                            writeBool false
                            writeString algorithmName
                            writeBytes publicKeyBlob
                        |]
                | HostBased(algorithmName, publicKeyBlob, clientHostName, clientUserName, signature) ->
                    Array.concat [|
                        writeString algorithmName
                        writeBytes publicKeyBlob
                        writeString clientHostName
                        writeString clientUserName
                        writeBytes signature
                    |]
            Array.concat [|
                [| MessageTypes.SSH_MSG_USERAUTH_REQUEST |]
                writeString userName
                writeString serviceName
                writeString methodName
                methodPayload
            |]

        | UserAuthFailure(authMethods, partialSuccess) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_USERAUTH_FAILURE |]
                writeNameList authMethods
                writeBool partialSuccess
            |]

        | UserAuthSuccess ->
            [| MessageTypes.SSH_MSG_USERAUTH_SUCCESS |]

        | UserAuthBanner(message, language) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_USERAUTH_BANNER |]
                writeString message
                writeString language
            |]

        | UserAuthPkOk(algorithmName, publicKeyBlob) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_USERAUTH_PK_OK |]
                writeString algorithmName
                writeBytes publicKeyBlob
            |]

        | GlobalRequest(requestName, wantReply, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_GLOBAL_REQUEST |]
                writeString requestName
                writeBool wantReply
                data
            |]

        | RequestSuccess(data) ->
            Array.append [| MessageTypes.SSH_MSG_REQUEST_SUCCESS |] data

        | RequestFailure ->
            [| MessageTypes.SSH_MSG_REQUEST_FAILURE |]

        | ChannelOpen(channelType, senderChannel, initialWindowSize, maximumPacketSize, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_OPEN |]
                writeString channelType
                writeUint32 senderChannel
                writeUint32 initialWindowSize
                writeUint32 maximumPacketSize
                data
            |]

        | ChannelOpenConfirmation(recipientChannel, senderChannel, initialWindowSize, maximumPacketSize, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_OPEN_CONFIRMATION |]
                writeUint32 recipientChannel
                writeUint32 senderChannel
                writeUint32 initialWindowSize
                writeUint32 maximumPacketSize
                data
            |]

        | ChannelOpenFailure(recipientChannel, reasonCode, description, language) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_OPEN_FAILURE |]
                writeUint32 recipientChannel
                writeUint32 reasonCode
                writeString description
                writeString language
            |]

        | ChannelWindowAdjust(recipientChannel, bytesToAdd) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_WINDOW_ADJUST |]
                writeUint32 recipientChannel
                writeUint32 bytesToAdd
            |]

        | ChannelData(recipientChannel, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_DATA |]
                writeUint32 recipientChannel
                writeBytes data
            |]

        | ChannelExtendedData(recipientChannel, dataTypeCode, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_EXTENDED_DATA |]
                writeUint32 recipientChannel
                writeUint32 dataTypeCode
                writeBytes data
            |]

        | ChannelEof(recipientChannel) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_EOF |]
                writeUint32 recipientChannel
            |]

        | ChannelClose(recipientChannel) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_CLOSE |]
                writeUint32 recipientChannel
            |]

        | ChannelRequest(recipientChannel, requestType, wantReply, data) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_REQUEST |]
                writeUint32 recipientChannel
                writeString requestType
                writeBool wantReply
                data
            |]

        | ChannelSuccess(recipientChannel) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_SUCCESS |]
                writeUint32 recipientChannel
            |]

        | ChannelFailure(recipientChannel) ->
            Array.concat [|
                [| MessageTypes.SSH_MSG_CHANNEL_FAILURE |]
                writeUint32 recipientChannel
            |]

        | RawMessage(msgType, data) ->
            Array.append [| msgType |] data

    /// Parse known channel requests completely; unknown requests retain opaque data.
    /// Malformed or trailing fields throw ArgumentException.
    let parseChannelRequest (requestType: string) (data: byte[]) : ChannelRequestData =
        let mutable consumed = 0
        let readUint32Original = readUint32
        let readStringOriginal = readString
        let readBytesOriginal = readBytes
        let readBoolOriginal = readBool
        let readUint32 data offset =
            let value = readUint32Original data offset
            consumed <- max consumed (offset + 4)
            value
        let readString data offset =
            let value, next = readStringOriginal data offset
            consumed <- max consumed next
            value, next
        let readBytes data offset =
            let value, next = readBytesOriginal data offset
            consumed <- max consumed next
            value, next
        let readBool data offset =
            let value, next = readBoolOriginal data offset
            consumed <- max consumed next
            value, next
        let finish request =
            if consumed <> data.Length then invalidArg "data" "Unexpected trailing SSH channel request fields"
            request
        match requestType with
        | "pty-req" ->
            let (term, offset1) = readString data 0
            let widthChars = readUint32 data offset1
            let heightRows = readUint32 data (offset1 + 4)
            let widthPixels = readUint32 data (offset1 + 8)
            let heightPixels = readUint32 data (offset1 + 12)
            let (modes, _) = readBytes data (offset1 + 16)
            finish (PtyReq(term, widthChars, heightRows, widthPixels, heightPixels, modes))

        | "shell" ->
            finish Shell

        | "exec" ->
            let (command, _) = readString data 0
            finish (Exec(command))

        | "subsystem" ->
            let (name, _) = readString data 0
            finish (Subsystem(name))

        | "window-change" ->
            let widthChars = readUint32 data 0
            let heightRows = readUint32 data 4
            let widthPixels = readUint32 data 8
            let heightPixels = readUint32 data 12
            finish (WindowChange(widthChars, heightRows, widthPixels, heightPixels))

        | "signal" ->
            let (signalName, _) = readString data 0
            finish (Signal(signalName))

        | "exit-status" ->
            let exitStatus = readUint32 data 0
            finish (ExitStatus(exitStatus))

        | "exit-signal" ->
            let (signalName, offset1) = readString data 0
            let (coreDumped, offset2) = readBool data offset1
            let (errorMessage, offset3) = readString data offset2
            let (language, _) = readString data offset3
            finish (ExitSignal(signalName, coreDumped, errorMessage, language))

        | _ ->
            Unknown(requestType, data)

    // Build channel request data payload
    let buildChannelRequestData (requestData: ChannelRequestData) : byte[] =
        match requestData with
        | PtyReq(term, widthChars, heightRows, widthPixels, heightPixels, modes) ->
            Array.concat [|
                writeString term
                writeUint32 widthChars
                writeUint32 heightRows
                writeUint32 widthPixels
                writeUint32 heightPixels
                writeBytes modes
            |]

        | Shell -> [||]

        | Exec(command) ->
            writeString command

        | Subsystem(name) ->
            writeString name

        | WindowChange(widthChars, heightRows, widthPixels, heightPixels) ->
            Array.concat [|
                writeUint32 widthChars
                writeUint32 heightRows
                writeUint32 widthPixels
                writeUint32 heightPixels
            |]

        | Signal(signalName) ->
            writeString signalName

        | ExitStatus(exitStatus) ->
            writeUint32 exitStatus

        | ExitSignal(signalName, coreDumped, errorMessage, language) ->
            Array.concat [|
                writeString signalName
                writeBool coreDumped
                writeString errorMessage
                writeString language
            |]

        | Unknown(_, data) ->
            data
