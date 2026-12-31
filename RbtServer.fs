namespace Rbt.Ssh

open System

/// Synchronous byte-stream transport abstraction used by RbtServer on both
/// ring-0 (rbt-os NetEndpoint TCP) and .NET (NetworkStream / in-memory tests).
type RbtSshTransport = {
    /// Read up to `count` bytes into `buf` at `offset`. Returns >0 bytes read,
    /// 0 on clean EOF/close, or <0 on transport error.
    Read: byte[] -> int -> int -> int
    /// Write `count` bytes from `buf` at `offset`. Returns bytes written (>0),
    /// or <=0 on transport error/close.
    Write: byte[] -> int -> int -> int
    /// Close the underlying transport.
    Close: unit -> unit
}

/// Configuration for the synchronous RFC 4253/4252/4254 SSH-2 server driver.
type RbtServerConfig = {
    ServerVersion: string
    HostKeyPublicBlob: byte[]
    HostKeyEd25519PrivateKey: byte[]
    Username: string
    Password: string option
    AuthorizedKeyBlob: byte[] option
    MaxAuthAttempts: int
    Banner: string
    Prompt: string
}

/// Application callbacks invoked by RbtServer once a session channel runs.
type RbtServerCallbacks = {
    /// Evaluate an interactive REPL line. Return `(output, shouldExit)`.
    EvalLine: string -> string * bool
    /// Evaluate an exec command. Return `(output, exitCode)`.
    EvalExec: string -> string * int
}

/// Pure-F#, #if RBT-compatible synchronous SSH-2 server state machine built
/// directly on Rbt.Ssh.Types, Rbt.Ssh.Crypto, and Rbt.Ssh.Packet.
module RbtServer =

    [<Literal>]
    let DefaultServerVersion = "SSH-2.0-RbtSsh_1.0"

    let private copySlice (src: byte[]) (srcOff: int) (dst: byte[]) (dstOff: int) (len: int) =
        if len > 0 then
#if RBT
            let mutable i = 0
            let limit8 = len - 7
            while i < limit8 do
                dst.[dstOff + i]     <- src.[srcOff + i]
                dst.[dstOff + i + 1] <- src.[srcOff + i + 1]
                dst.[dstOff + i + 2] <- src.[srcOff + i + 2]
                dst.[dstOff + i + 3] <- src.[srcOff + i + 3]
                dst.[dstOff + i + 4] <- src.[srcOff + i + 4]
                dst.[dstOff + i + 5] <- src.[srcOff + i + 5]
                dst.[dstOff + i + 6] <- src.[srcOff + i + 6]
                dst.[dstOff + i + 7] <- src.[srcOff + i + 7]
                i <- i + 8
            while i < len do
                dst.[dstOff + i] <- src.[srcOff + i]
                i <- i + 1
#else
            Buffer.BlockCopy(src, srcOff, dst, dstOff, len)
#endif

    let private zeroBytes (buf: byte[]) (off: int) (len: int) =
        if len > 0 then
#if RBT
            for i = 0 to len - 1 do buf.[off + i] <- 0uy
#else
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(Span<byte>(buf, off, len))
#endif

    let private cloneBytes (src: byte[]) : byte[] =
        let out = Array.zeroCreate<byte> src.Length
        copySlice src 0 out 0 src.Length
        out

    let private asciiBytes (s: string) : byte[] =
        let out = Array.zeroCreate<byte> s.Length
        for i = 0 to s.Length - 1 do
            out.[i] <- byte (int s.[i] &&& 0x7F)
        out

    let private asciiString (buf: byte[]) (offset: int) (count: int) : string =
        if count <= 0 then ""
        else
            let chars = Array.zeroCreate<char> count
            for i = 0 to count - 1 do
                chars.[i] <- char (int buf.[offset + i])
            String(chars)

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
                else cp <- 0xFFFD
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
            copySlice buf 0 out 0 n
            out

    let private ctEqual (a: byte[]) (b: byte[]) : bool =
        if a.Length <> b.Length then false
        else
            let mutable diff = 0
            for i = 0 to a.Length - 1 do
                diff <- diff ||| (int a.[i] ^^^ int b.[i])
            diff = 0

    let private isAllZero (a: byte[]) : bool =
        let mutable acc = 0
        for i = 0 to a.Length - 1 do
            acc <- acc ||| int a.[i]
        acc = 0

    let private startsWith (s: string) (prefix: string) : bool =
        if s.Length < prefix.Length then false
        else
            let mutable ok = true
            let mutable i = 0
            while ok && i < prefix.Length do
                if s.[i] <> prefix.[i] then ok <- false
                i <- i + 1
            ok

    let private base64DecodeVal (c: char) : int =
        let code = int c
        if code >= int 'A' && code <= int 'Z' then code - int 'A'
        elif code >= int 'a' && code <= int 'z' then code - int 'a' + 26
        elif code >= int '0' && code <= int '9' then code - int '0' + 52
        elif c = '+' then 62
        elif c = '/' then 63
        elif c = '=' then -2
        else -1

    /// Decode standard Base64 (ignoring whitespace) into raw bytes.
    let base64Decode (input: string) : byte[] option =
        let clean = Array.zeroCreate<char> input.Length
        let mutable n = 0
        for i = 0 to input.Length - 1 do
            let c = input.[i]
            if c <> ' ' && c <> '\t' && c <> '\r' && c <> '\n' then
                clean.[n] <- c
                n <- n + 1
        if n = 0 then Some [||]
        elif n % 4 <> 0 then None
        else
            let mutable pad = 0
            if clean.[n - 1] = '=' then pad <- pad + 1
            if clean.[n - 2] = '=' then pad <- pad + 1
            let outLen = (n / 4) * 3 - pad
            let out = Array.zeroCreate<byte> outLen
            let mutable i = 0
            let mutable o = 0
            let mutable ok = true
            while ok && i < n do
                let v0 = base64DecodeVal clean.[i]
                let v1 = base64DecodeVal clean.[i + 1]
                let v2 = base64DecodeVal clean.[i + 2]
                let v3 = base64DecodeVal clean.[i + 3]
                if v0 < 0 || v1 < 0 || v2 = -1 || v3 = -1 then ok <- false
                elif (v2 = -2 && v3 <> -2) || (v2 = -2 && i + 4 < n) || (v3 = -2 && i + 4 < n) then ok <- false
                else
                    let b2 = if v2 = -2 then 0 else v2
                    let b3 = if v3 = -2 then 0 else v3
                    let triple = (v0 <<< 18) ||| (v1 <<< 12) ||| (b2 <<< 6) ||| b3
                    if o < outLen then out.[o] <- byte ((triple >>> 16) &&& 0xFF); o <- o + 1
                    if o < outLen then out.[o] <- byte ((triple >>> 8) &&& 0xFF); o <- o + 1
                    if o < outLen then out.[o] <- byte (triple &&& 0xFF); o <- o + 1
                    i <- i + 4
            if ok then Some out else None

    /// Format a SHA-256 digest as standard OpenSSH "SHA256:<base64-no-pad>".
    let formatFingerprintSha256 (publicKeyBlob: byte[]) : string =
        let digest = Crypto.sha256 publicKeyBlob
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        let len = digest.Length
        let mutable out = "SHA256:"
        let mutable i = 0
        while i < len do
            let b0 = int digest.[i]
            let b1 = if i + 1 < len then int digest.[i + 1] else 0
            let b2 = if i + 2 < len then int digest.[i + 2] else 0
            let n = (b0 <<< 16) ||| (b1 <<< 8) ||| b2
            out <- out + alphabet.Substring((n >>> 18) &&& 63, 1)
            out <- out + alphabet.Substring((n >>> 12) &&& 63, 1)
            if i + 1 < len then out <- out + alphabet.Substring((n >>> 6) &&& 63, 1)
            if i + 2 < len then out <- out + alphabet.Substring(n &&& 63, 1)
            i <- i + 3
        out

    let private isTrimSpace (c: char) = c = ' ' || c = '\t' || c = '\r' || c = '\n'

    let private trimSpace (s: string) : string =
        let mutable a = 0
        while a < s.Length && isTrimSpace s.[a] do a <- a + 1
        let mutable b = s.Length
        while b > a && isTrimSpace s.[b - 1] do b <- b - 1
        if a = 0 && b = s.Length then s
        else s.Substring(a, b - a)

    /// Parse an OpenSSH authorized_keys line ("ssh-ed25519 AAAA... [comment]")
    /// and verify its blob is a well-formed 32-byte ssh-ed25519 public key.
    let parseAuthorizedEd25519Key (line: string) : byte[] option =
        let trimmed = trimSpace line
        if trimmed.Length = 0 then None
        else
            let mutable sp1 = -1
            let mutable i = 0
            while i < trimmed.Length && sp1 < 0 do
                if trimmed.[i] = ' ' || trimmed.[i] = '\t' then sp1 <- i
                i <- i + 1
            if sp1 < 0 then None
            else
                let alg = trimmed.Substring(0, sp1)
                if alg <> Algorithms.HOSTKEY_SSH_ED25519 then None
                else
                    let mutable start = sp1
                    while start < trimmed.Length && (trimmed.[start] = ' ' || trimmed.[start] = '\t') do
                        start <- start + 1
                    let mutable sp2 = start
                    while sp2 < trimmed.Length && trimmed.[sp2] <> ' ' && trimmed.[sp2] <> '\t' do
                        sp2 <- sp2 + 1
                    let b64 = trimmed.Substring(start, sp2 - start)
                    match base64Decode b64 with
                    | Some blob ->
                        match Crypto.parsePublicKeyBlob blob with
                        | Some (blobAlg, rest) when blobAlg = Algorithms.HOSTKEY_SSH_ED25519 && rest.Length = 36 ->
                            let klen =
                                (int rest.[0] <<< 24)
                                ||| (int rest.[1] <<< 16)
                                ||| (int rest.[2] <<< 8)
                                ||| int rest.[3]
                            if klen = 32 then Some blob else None
                        | _ -> None
                    | None -> None

    /// Generate an Ed25519 host key pair returning `(publicKeyBlob, rawPrivateKey)`.
    let generateEd25519HostKeyPair () : byte[] * byte[] =
        let (pubKey, privKey) = Crypto.generateEd25519KeyPair ()
        (Crypto.buildEd25519PublicKeyBlob pubKey, privKey)

    /// Increment a 16-byte big-endian AES-CTR counter by `blocks`.
    let private advanceCounter (ctr: byte[]) (blocks: int) =
        let mutable add = int64 blocks
        let mutable i = ctr.Length - 1
        while i >= 0 && add > 0L do
            let sum = int64 ctr.[i] + (add &&& 0xFFL)
            ctr.[i] <- byte (sum &&& 0xFFL)
            add <- (add >>> 8) + (sum >>> 8)
            i <- i - 1

    let private writeRange (io: RbtSshTransport) (data: byte[]) (startOff: int) (count: int) : Result<unit, string> =
        let mutable off = startOff
        let stop = startOff + count
        let mutable err : string option = None
        while err.IsNone && off < stop do
            let n = io.Write data off (stop - off)
            if n <= 0 then err <- Some "write failed"
            else off <- off + n
        match err with
        | Some e -> Error e
        | None -> Ok ()

    let private writeAll (io: RbtSshTransport) (data: byte[]) : Result<unit, string> =
        writeRange io data 0 data.Length

    type private SessionWire = {
        Io: RbtSshTransport
        ServerVersion: string
        mutable ClientVersion: string
        mutable Encrypted: bool
        mutable C2sSeq: uint32
        mutable S2cSeq: uint32
        mutable C2sIv: byte[]
        mutable S2cIv: byte[]
        mutable C2sEncKey: byte[]
        mutable S2cEncKey: byte[]
        mutable C2sMacKey: byte[]
        mutable S2cMacKey: byte[]
        mutable SessionId: byte[] option
        RxBuf: byte[]
        mutable RxOff: int
        mutable RxLen: int
        mutable PktBuf: byte[]
        mutable TxBuf: byte[]
#if !RBT
        mutable C2sCipher: Crypto.Aes256CtrCipher option
        mutable S2cCipher: Crypto.Aes256CtrCipher option
        mutable C2sHmac: Crypto.IncrementalHmacSha256 option
        mutable S2cHmac: Crypto.IncrementalHmacSha256 option
#endif
    }

    let private ensureBuf (cur: byte[]) (needed: int) : byte[] =
        if cur.Length >= needed then cur
        else
            let mutable cap = max 4096 cur.Length
            while cap < needed do cap <- cap * 2
            zeroBytes cur 0 cur.Length
            Array.zeroCreate<byte> cap

    let private disposeWireCrypto (w: SessionWire) =
#if !RBT
        match w.C2sCipher with Some c -> (c :> IDisposable).Dispose(); w.C2sCipher <- None | None -> ()
        match w.S2cCipher with Some c -> (c :> IDisposable).Dispose(); w.S2cCipher <- None | None -> ()
        match w.C2sHmac with Some h -> (h :> IDisposable).Dispose(); w.C2sHmac <- None | None -> ()
        match w.S2cHmac with Some h -> (h :> IDisposable).Dispose(); w.S2cHmac <- None | None -> ()
#endif
        zeroBytes w.RxBuf 0 w.RxBuf.Length
        zeroBytes w.PktBuf 0 w.PktBuf.Length
        zeroBytes w.TxBuf 0 w.TxBuf.Length

    let private readExactInto (w: SessionWire) (dst: byte[]) (dstOff: int) (count: int) : Result<unit, string> =
        let mutable written = 0
        let mutable err : string option = None
        // Drain any bytes buffered during version banner read first.
        let buffered = w.RxLen - w.RxOff
        if buffered > 0 then
            let take = min buffered count
            copySlice w.RxBuf w.RxOff dst dstOff take
            w.RxOff <- w.RxOff + take
            if w.RxOff = w.RxLen then
                w.RxOff <- 0
                w.RxLen <- 0
            written <- take
        while err.IsNone && written < count do
            let n = w.Io.Read dst (dstOff + written) (count - written)
            if n <= 0 then err <- Some "eof"
            else written <- written + n
        match err with
        | Some e -> Error e
        | None -> Ok ()

    /// Buffered line reader: reads up to 256 bytes at a time into `w.RxBuf`
    /// instead of 1-byte `io.Read` syscalls, keeping any pipelined KEXINIT
    /// bytes intact in `w.RxBuf` for subsequent `readExactInto` calls.
    let private readLine (w: SessionWire) (maxLen: int) : Result<string, string> =
        let buf = Array.zeroCreate<byte> maxLen
        let mutable n = 0
        let mutable done_ = false
        let mutable err : string option = None
        while not done_ && err.IsNone do
            if w.RxOff >= w.RxLen then
                w.RxOff <- 0
                w.RxLen <- 0
                let chunk = min w.RxBuf.Length (max 1 (maxLen + 2 - n))
                let got = w.Io.Read w.RxBuf 0 chunk
                if got <= 0 then err <- Some "eof"
                else w.RxLen <- got
            else
                // Scan buffered chunk for '\n'
                let mutable i = w.RxOff
                let mutable foundNl = -1
                while foundNl < 0 && i < w.RxLen do
                    if w.RxBuf.[i] = 10uy then foundNl <- i
                    i <- i + 1
                if foundNl >= 0 then
                    let segLen = foundNl - w.RxOff
                    if n + segLen > maxLen then
                        // Allow one trailing '\r' when n + segLen = maxLen + 1
                        if n + segLen = maxLen + 1 && segLen > 0 && w.RxBuf.[foundNl - 1] = 13uy then
                            copySlice w.RxBuf w.RxOff buf n (segLen - 1)
                            n <- n + segLen - 1
                            w.RxOff <- foundNl + 1
                            done_ <- true
                        else
                            err <- Some "line too long"
                    else
                        if segLen > 0 then
                            copySlice w.RxBuf w.RxOff buf n segLen
                            n <- n + segLen
                        if n > 0 && buf.[n - 1] = 13uy then n <- n - 1
                        w.RxOff <- foundNl + 1
                        done_ <- true
                else
                    let segLen = w.RxLen - w.RxOff
                    if n + segLen > maxLen then
                        err <- Some "line too long"
                    else
                        copySlice w.RxBuf w.RxOff buf n segLen
                        n <- n + segLen
                        w.RxOff <- 0
                        w.RxLen <- 0
        match err with
        | Some e -> Error e
        | None -> Ok (asciiString buf 0 n)

    let private sendPacket (w: SessionWire) (payload: byte[]) : Result<unit, string> =
        if payload.Length = 0 then Error "empty payload"
        else
            let blockSize = if w.Encrypted then Constants.BlockSize else 8
            let minPadding = 4
            let unpaddedLen = 5 + payload.Length
            let rem = unpaddedLen % blockSize
            let mutable padLen = if rem = 0 then 0 else blockSize - rem
            if padLen < minPadding then padLen <- padLen + blockSize
            let pktLen = 1 + payload.Length + padLen
            if uint32 pktLen > Constants.MaxSendPacketLength then
                Error "packet too large"
            else
                let totalPlain = 4 + pktLen
                let seq = w.S2cSeq
                w.S2cSeq <- w.S2cSeq + 1u
                if not w.Encrypted then
                    w.TxBuf <- ensureBuf w.TxBuf totalPlain
                    let buf = w.TxBuf
                    buf.[0] <- byte (pktLen >>> 24)
                    buf.[1] <- byte (pktLen >>> 16)
                    buf.[2] <- byte (pktLen >>> 8)
                    buf.[3] <- byte pktLen
                    buf.[4] <- byte padLen
                    copySlice payload 0 buf 5 payload.Length
                    let pad = Crypto.randomBytes padLen
                    copySlice pad 0 buf (5 + payload.Length) padLen
                    writeRange w.Io buf 0 totalPlain
                else
#if !RBT
                    let totalWire = totalPlain + Constants.MacLength
                    w.TxBuf <- ensureBuf w.TxBuf totalWire
                    let buf = w.TxBuf
                    buf.[0] <- byte (pktLen >>> 24)
                    buf.[1] <- byte (pktLen >>> 16)
                    buf.[2] <- byte (pktLen >>> 8)
                    buf.[3] <- byte pktLen
                    buf.[4] <- byte padLen
                    copySlice payload 0 buf 5 payload.Length
                    System.Security.Cryptography.RandomNumberGenerator.Fill(Span<byte>(buf, 5 + payload.Length, padLen))
                    match w.S2cCipher, w.S2cHmac with
                    | Some cipher, Some hmac ->
                        hmac.ComputePacketMac(seq, buf, 0, totalPlain, buf, totalPlain)
                        cipher.TransformInPlace(w.S2cIv, buf, 0, totalPlain)
                        writeRange w.Io buf 0 totalWire
                    | _ ->
                        Error "missing cached server write crypto"
#else
                    // Build [seq(4) || pkt(totalPlain)] in one contiguous buffer for MAC,
                    // avoiding Array.append allocations on #if RBT.
                    let macInput = Array.zeroCreate<byte> (4 + totalPlain)
                    macInput.[0] <- byte (seq >>> 24)
                    macInput.[1] <- byte (seq >>> 16)
                    macInput.[2] <- byte (seq >>> 8)
                    macInput.[3] <- byte seq
                    macInput.[4] <- byte (pktLen >>> 24)
                    macInput.[5] <- byte (pktLen >>> 16)
                    macInput.[6] <- byte (pktLen >>> 8)
                    macInput.[7] <- byte pktLen
                    macInput.[8] <- byte padLen
                    copySlice payload 0 macInput 9 payload.Length
                    let pad = Crypto.randomBytes padLen
                    copySlice pad 0 macInput (9 + payload.Length) padLen
                    let mac = Crypto.hmacSha256 w.S2cMacKey macInput
                    let pkt = Array.zeroCreate<byte> totalPlain
                    copySlice macInput 4 pkt 0 totalPlain
                    let ct = Crypto.aes256CtrEncrypt w.S2cEncKey w.S2cIv pkt
                    advanceCounter w.S2cIv (totalPlain / Constants.BlockSize)
                    w.TxBuf <- ensureBuf w.TxBuf (totalPlain + Constants.MacLength)
                    copySlice ct 0 w.TxBuf 0 totalPlain
                    copySlice mac 0 w.TxBuf totalPlain Constants.MacLength
                    writeRange w.Io w.TxBuf 0 (totalPlain + Constants.MacLength)
#endif

    let private sendMsg (w: SessionWire) (msg: SshMessage) : Result<unit, string> =
        sendPacket w (Packet.buildMessagePayload msg)

    let private validPacketLen (blockSize: int) (len: uint32) : bool =
        len <= Constants.MaxReceivePacketLength
        && len >= uint32 (max 16 blockSize - 4)
        && (uint64 len + 4UL) % uint64 blockSize = 0UL

    let private recvPacket (w: SessionWire) : Result<byte[], string> =
        if not w.Encrypted then
            w.PktBuf <- ensureBuf w.PktBuf 4
            match readExactInto w w.PktBuf 0 4 with
            | Error e -> Error e
            | Ok () ->
                let pktLen = Packet.readUint32 w.PktBuf 0
                if not (validPacketLen 8 pktLen) then Error "invalid packet length"
                else
                    let bodyLen = int pktLen
                    w.PktBuf <- ensureBuf w.PktBuf bodyLen
                    match readExactInto w w.PktBuf 0 bodyLen with
                    | Error e -> Error e
                    | Ok () ->
                        let padLen = int w.PktBuf.[0]
                        let payLen = bodyLen - padLen - 1
                        if padLen < 4 || payLen < 1 then Error "invalid padding"
                        else
                            let payload = Array.zeroCreate<byte> payLen
                            copySlice w.PktBuf 1 payload 0 payLen
                            w.C2sSeq <- w.C2sSeq + 1u
                            Ok payload
        else
            let blockSize = Constants.BlockSize
            w.PktBuf <- ensureBuf w.PktBuf blockSize
            match readExactInto w w.PktBuf 0 blockSize with
            | Error e -> Error e
            | Ok () ->
#if !RBT
                match w.C2sCipher, w.C2sHmac with
                | Some cipher, Some hmac ->
                    cipher.TransformInPlace(w.C2sIv, w.PktBuf, 0, blockSize)
                    let pktLen = Packet.readUint32 w.PktBuf 0
                    if not (validPacketLen blockSize pktLen) then
                        zeroBytes w.PktBuf 0 blockSize
                        Error "invalid encrypted packet length"
                    else
                        let totalEnc = 4 + int pktLen
                        let remLen = totalEnc - blockSize
                        let totalWithMac = totalEnc + Constants.MacLength
                        if w.PktBuf.Length < totalWithMac then
                            let savedFirst = Array.zeroCreate<byte> blockSize
                            copySlice w.PktBuf 0 savedFirst 0 blockSize
                            w.PktBuf <- ensureBuf w.PktBuf totalWithMac
                            copySlice savedFirst 0 w.PktBuf 0 blockSize
                            zeroBytes savedFirst 0 blockSize
                        match readExactInto w w.PktBuf blockSize (remLen + Constants.MacLength) with
                        | Error e ->
                            zeroBytes w.PktBuf 0 totalWithMac
                            Error e
                        | Ok () ->
                            if remLen > 0 then
                                cipher.TransformInPlace(w.C2sIv, w.PktBuf, blockSize, remLen)
                            let seq = w.C2sSeq
                            if not (hmac.VerifyPacketMac(seq, w.PktBuf, 0, totalEnc, ReadOnlySpan<byte>(w.PktBuf, totalEnc, Constants.MacLength))) then
                                zeroBytes w.PktBuf 0 totalWithMac
                                Error "mac verification failed"
                            else
                                let padLen = int w.PktBuf.[4]
                                let payLen = int pktLen - padLen - 1
                                if padLen < 4 || payLen < 1 then
                                    zeroBytes w.PktBuf 0 totalWithMac
                                    Error "invalid encrypted padding"
                                else
                                    let payload = Array.zeroCreate<byte> payLen
                                    copySlice w.PktBuf 5 payload 0 payLen
                                    zeroBytes w.PktBuf 0 totalWithMac
                                    w.C2sSeq <- w.C2sSeq + 1u
                                    Ok payload
                | _ -> Error "missing cached server read crypto"
#else
                let encFirst = Array.zeroCreate<byte> blockSize
                copySlice w.PktBuf 0 encFirst 0 blockSize
                let decFirst = Crypto.aes256CtrDecrypt w.C2sEncKey w.C2sIv encFirst
                advanceCounter w.C2sIv 1
                let pktLen = Packet.readUint32 decFirst 0
                if not (validPacketLen blockSize pktLen) then Error "invalid encrypted packet length"
                else
                    let totalEnc = 4 + int pktLen
                    let remLen = totalEnc - blockSize
                    let encRem = Array.zeroCreate<byte> remLen
                    match readExactInto w encRem 0 remLen with
                    | Error e -> Error e
                    | Ok () ->
                        let mac = Array.zeroCreate<byte> Constants.MacLength
                        match readExactInto w mac 0 Constants.MacLength with
                        | Error e -> Error e
                        | Ok () ->
                            let decRem =
                                if remLen = 0 then [||]
                                else
                                    let out = Crypto.aes256CtrDecrypt w.C2sEncKey w.C2sIv encRem
                                    advanceCounter w.C2sIv (remLen / blockSize)
                                    out
                            let seq = w.C2sSeq
                            let macInput = Array.zeroCreate<byte> (4 + totalEnc)
                            macInput.[0] <- byte (seq >>> 24)
                            macInput.[1] <- byte (seq >>> 16)
                            macInput.[2] <- byte (seq >>> 8)
                            macInput.[3] <- byte seq
                            copySlice decFirst 0 macInput 4 blockSize
                            if remLen > 0 then copySlice decRem 0 macInput (4 + blockSize) remLen
                            if not (Crypto.verifyHmacSha256 w.C2sMacKey macInput mac) then
                                Error "mac verification failed"
                            else
                                let padLen = int macInput.[8]
                                let payLen = int pktLen - padLen - 1
                                if padLen < 4 || payLen < 1 then Error "invalid encrypted padding"
                                else
                                    let payload = Array.zeroCreate<byte> payLen
                                    copySlice macInput 9 payload 0 payLen
                                    w.C2sSeq <- w.C2sSeq + 1u
                                    Ok payload
#endif

    let private recvMsgWithPayload (w: SessionWire) : Result<SshMessage * byte[], string> =
        let mutable result : Result<SshMessage * byte[], string> option = None
        while result.IsNone do
            match recvPacket w with
            | Error e -> result <- Some (Error e)
            | Ok payload ->
                let parsed =
                    try Ok (Packet.parseMessage payload)
                    with _ -> Error "parseMessage failed"
                match parsed with
                | Error e -> result <- Some (Error e)
                | Ok (Ignore _) | Ok (Debug _) -> ()
                | Ok msg -> result <- Some (Ok (msg, payload))
        match result with
        | Some r -> r
        | None -> Error "unreachable"

    let private recvMsg (w: SessionWire) : Result<SshMessage, string> =
        match recvMsgWithPayload w with
        | Ok (msg, _) -> Ok msg
        | Error e -> Error e

    let private negotiate (clientList: string list) (serverList: string list) : string option =
        let mutable found : string option = None
        for c in clientList do
            if found.IsNone then
                for s in serverList do
                    if found.IsNone && c = s then found <- Some c
        found

    let private buildServerKexInit () : SshMessage =
        let cookie = Crypto.randomBytes 16
        KexInit(
            cookie,
            [ Algorithms.KEX_CURVE25519_SHA256; Algorithms.KEX_CURVE25519_SHA256_LIBSSH ],
            [ Algorithms.HOSTKEY_SSH_ED25519 ],
            [ Algorithms.CIPHER_AES256_CTR ],
            [ Algorithms.CIPHER_AES256_CTR ],
            [ Algorithms.MAC_HMAC_SHA2_256 ],
            [ Algorithms.MAC_HMAC_SHA2_256 ],
            [ Algorithms.COMPRESSION_NONE ],
            [ Algorithms.COMPRESSION_NONE ],
            [], [],
            false
        )

    let private computeExchangeHash
        (clientVersion: string)
        (serverVersion: string)
        (clientKexPayload: byte[])
        (serverKexPayload: byte[])
        (hostKeyBlob: byte[])
        (clientEphPub: byte[])
        (serverEphPub: byte[])
        (sharedSecret: byte[]) : byte[] =
        let hashInput = Array.concat [|
            Packet.writeString clientVersion
            Packet.writeString serverVersion
            Packet.writeBytes clientKexPayload
            Packet.writeBytes serverKexPayload
            Packet.writeBytes hostKeyBlob
            Packet.writeBytes clientEphPub
            Packet.writeBytes serverEphPub
            Crypto.encodePositiveMpint sharedSecret
        |]
        Crypto.sha256 hashInput

    let private performKex (w: SessionWire) (cfg: RbtServerConfig) (initialClientKex: (SshMessage * byte[]) option) : Result<unit, string> =
        let serverKex = buildServerKexInit ()
        let serverKexPayload = Packet.buildMessagePayload serverKex
        match sendPacket w serverKexPayload with
        | Error e -> Error e
        | Ok () ->
            let clientKexRes =
                match initialClientKex with
                | Some pair -> Ok pair
                | None -> recvMsgWithPayload w
            match clientKexRes with
            | Error e -> Error e
            | Ok (KexInit(_, cKex, cHk, cEncCS, cEncSC, cMacCS, cMacSC, cCompCS, cCompSC, _, _, cFollows), clientKexPayload) ->
                let sKex = [ Algorithms.KEX_CURVE25519_SHA256; Algorithms.KEX_CURVE25519_SHA256_LIBSSH ]
                let sHk = [ Algorithms.HOSTKEY_SSH_ED25519 ]
                let sEnc = [ Algorithms.CIPHER_AES256_CTR ]
                let sMac = [ Algorithms.MAC_HMAC_SHA2_256 ]
                let sComp = [ Algorithms.COMPRESSION_NONE ]
                match negotiate cKex sKex, negotiate cHk sHk, negotiate cEncCS sEnc, negotiate cEncSC sEnc,
                      negotiate cMacCS sMac, negotiate cMacSC sMac, negotiate cCompCS sComp, negotiate cCompSC sComp with
                | Some kexAlg, Some hkAlg, Some _, Some _, Some _, Some _, Some _, Some _ ->
                    // RFC 4253 §7.1: discard optimistic guess packet if wrong
                    let badGuess =
                        cFollows && (
                            (match cKex with h :: _ -> h <> kexAlg | [] -> true) ||
                            (match cHk with h :: _ -> h <> hkAlg | [] -> true)
                        )
                    let skipRes =
                        if badGuess then
                            match recvPacket w with
                            | Ok _ -> Ok ()
                            | Error e -> Error e
                        else Ok ()
                    match skipRes with
                    | Error e -> Error e
                    | Ok () ->
                        match recvMsg w with
                        | Error e -> Error e
                        | Ok (KexEcdhInit clientEphPub) ->
                            let (serverEphPub, serverEphPriv) = Crypto.generateCurve25519KeyPair ()
                            match Crypto.computeCurve25519SharedSecret serverEphPriv clientEphPub with
                            | None -> Error "x25519 failed"
                            | Some sharedSecret when isAllZero sharedSecret -> Error "low-order x25519 key"
                            | Some sharedSecret ->
                                let h =
                                    computeExchangeHash
                                        w.ClientVersion w.ServerVersion
                                        clientKexPayload serverKexPayload
                                        cfg.HostKeyPublicBlob
                                        clientEphPub serverEphPub sharedSecret
                                let sessionId =
                                    match w.SessionId with
                                    | Some sid -> sid
                                    | None ->
                                        w.SessionId <- Some h
                                        h
                                let rawSig = Crypto.signEd25519 cfg.HostKeyEd25519PrivateKey h
                                let sigBlob = Crypto.buildEd25519SignatureBlob rawSig
                                match sendMsg w (KexEcdhReply(cfg.HostKeyPublicBlob, serverEphPub, sigBlob)) with
                                | Error e -> Error e
                                | Ok () ->
                                    match sendMsg w NewKeys with
                                    | Error e -> Error e
                                    | Ok () ->
                                        match recvMsg w with
                                        | Error e -> Error e
                                        | Ok NewKeys ->
                                            let keys = Crypto.deriveAllKeys sharedSecret h sessionId
                                            w.C2sIv <- cloneBytes keys.ClientToServerIV
                                            w.S2cIv <- cloneBytes keys.ServerToClientIV
                                            w.C2sEncKey <- keys.ClientToServerEncryptionKey
                                            w.S2cEncKey <- keys.ServerToClientEncryptionKey
                                            w.C2sMacKey <- keys.ClientToServerMacKey
                                            w.S2cMacKey <- keys.ServerToClientMacKey
#if !RBT
                                            match w.C2sCipher with Some c -> (c :> IDisposable).Dispose() | None -> ()
                                            match w.S2cCipher with Some c -> (c :> IDisposable).Dispose() | None -> ()
                                            match w.C2sHmac with Some h -> (h :> IDisposable).Dispose() | None -> ()
                                            match w.S2cHmac with Some h -> (h :> IDisposable).Dispose() | None -> ()
                                            w.C2sCipher <- Some (new Crypto.Aes256CtrCipher(w.C2sEncKey))
                                            w.S2cCipher <- Some (new Crypto.Aes256CtrCipher(w.S2cEncKey))
                                            w.C2sHmac <- Some (new Crypto.IncrementalHmacSha256(w.C2sMacKey))
                                            w.S2cHmac <- Some (new Crypto.IncrementalHmacSha256(w.S2cMacKey))
#endif
                                            w.Encrypted <- true
                                            Ok ()
                                        | Ok _ -> Error "expected NEWKEYS"
                        | Ok _ -> Error "expected KEX_ECDH_INIT"
                | _ -> Error "kex algorithm negotiation failed"
            | Ok _ -> Error "expected KEXINIT"

    let private exchangeVersions (w: SessionWire) : Result<unit, string> =
        match writeAll w.Io (asciiBytes (w.ServerVersion + "\r\n")) with
        | Error e -> Error e
        | Ok () ->
            let mutable tries = 0
            let mutable result : Result<string, string> option = None
            while result.IsNone && tries < 16 do
                tries <- tries + 1
                match readLine w 255 with
                | Error e -> result <- Some (Error e)
                | Ok line ->
                    if startsWith line "SSH-" then
                        if startsWith line "SSH-2.0-" || startsWith line "SSH-1.99-" then
                            result <- Some (Ok line)
                        else
                            result <- Some (Error "unsupported ssh version")
            match result with
            | Some (Ok clientVer) ->
                w.ClientVersion <- clientVer
                Ok ()
            | Some (Error e) -> Error e
            | None -> Error "no ssh version line"

    let private buildPkSigData
        (sessionId: byte[])
        (userName: string)
        (serviceName: string)
        (algName: string)
        (pubKeyBlob: byte[]) : byte[] =
        Array.concat [|
            Packet.writeBytes sessionId
            [| MessageTypes.SSH_MSG_USERAUTH_REQUEST |]
            Packet.writeString userName
            Packet.writeString serviceName
            Packet.writeString "publickey"
            Packet.writeBool true
            Packet.writeString algName
            Packet.writeBytes pubKeyBlob
        |]

    let private availableMethods (cfg: RbtServerConfig) : string list =
        let m1 = match cfg.Password with Some _ -> [ "password" ] | None -> []
        match cfg.AuthorizedKeyBlob with
        | Some _ -> "publickey" :: m1
        | None -> m1

    let private runAuth (w: SessionWire) (cfg: RbtServerConfig) : Result<string, string> =
        match recvMsg w with
        | Error e -> Error e
        | Ok (ServiceRequest "ssh-userauth") ->
            match sendMsg w (ServiceAccept "ssh-userauth") with
            | Error e -> Error e
            | Ok () ->
                let sessionId =
                    match w.SessionId with
                    | Some sid -> sid
                    | None -> [||]
                let methods = availableMethods cfg
                let maxAttempts = if cfg.MaxAuthAttempts > 0 then cfg.MaxAuthAttempts else 6
                let mutable attempts = 0
                let mutable result : Result<string, string> option = None
                while result.IsNone do
                    match recvMsgWithPayload w with
                    | Error e -> result <- Some (Error e)
                    | Ok (KexInit _ as ck, ckp) ->
                        match performKex w cfg (Some (ck, ckp)) with
                        | Error e -> result <- Some (Error e)
                        | Ok () -> ()
                    | Ok (Disconnect (_, desc, _), _) ->
                        result <- Some (Error ("disconnect: " + desc))
                    | Ok (UserAuthRequest (user, service, method, data), _) ->
                        if service <> "ssh-connection" then
                            sendMsg w (Disconnect(DisconnectReason.SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, "unsupported service", "")) |> ignore
                            result <- Some (Error "unsupported auth service")
                        else
                            attempts <- attempts + 1
                            if attempts > maxAttempts then
                                sendMsg w (Disconnect(DisconnectReason.SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE, "too many auth attempts", "")) |> ignore
                                result <- Some (Error "too many auth attempts")
                            else
                                match method, data with
                                | "none", _ ->
                                    match sendMsg w (UserAuthFailure(methods, false)) with
                                    | Error e -> result <- Some (Error e)
                                    | Ok () -> ()
                                | "password", Password pw ->
                                    let okUser = (user = cfg.Username)
                                    let okPw =
                                        match cfg.Password with
                                        | Some expected -> ctEqual (utf8Encode pw) (utf8Encode expected)
                                        | None -> false
                                    if okUser && okPw then
                                        match sendMsg w UserAuthSuccess with
                                        | Error e -> result <- Some (Error e)
                                        | Ok () -> result <- Some (Ok user)
                                    else
                                        match sendMsg w (UserAuthFailure(methods, false)) with
                                        | Error e -> result <- Some (Error e)
                                        | Ok () -> ()
                                | "publickey", PublicKey (alg, pubBlob, sigOpt) ->
                                    let keyOk =
                                        user = cfg.Username
                                        && alg = Algorithms.HOSTKEY_SSH_ED25519
                                        && match cfg.AuthorizedKeyBlob with
                                           | Some authBlob -> ctEqual authBlob pubBlob
                                           | None -> false
                                    match keyOk, sigOpt with
                                    | true, None ->
                                        match sendMsg w (UserAuthPkOk(alg, pubBlob)) with
                                        | Error e -> result <- Some (Error e)
                                        | Ok () -> ()
                                    | true, Some sigBlob ->
                                        let sigData = buildPkSigData sessionId user service alg pubBlob
                                        if Crypto.verifyPublicKeySignature alg pubBlob sigBlob sigData then
                                            match sendMsg w UserAuthSuccess with
                                            | Error e -> result <- Some (Error e)
                                            | Ok () -> result <- Some (Ok user)
                                        else
                                            match sendMsg w (UserAuthFailure(methods, false)) with
                                            | Error e -> result <- Some (Error e)
                                            | Ok () -> ()
                                    | _ ->
                                        match sendMsg w (UserAuthFailure(methods, false)) with
                                        | Error e -> result <- Some (Error e)
                                        | Ok () -> ()
                                | _ ->
                                    match sendMsg w (UserAuthFailure(methods, false)) with
                                    | Error e -> result <- Some (Error e)
                                    | Ok () -> ()
                    | Ok _ ->
                        result <- Some (Error "expected USERAUTH_REQUEST")
                match result with
                | Some r -> r
                | None -> Error "unreachable"
        | Ok _ -> Error "expected SERVICE_REQUEST ssh-userauth"

    let private normalizeCrlf (s: string) : string =
        let mutable extra = 0
        let mutable prevCr = false
        for i = 0 to s.Length - 1 do
            let c = s.[i]
            if c = '\n' && not prevCr then
                extra <- extra + 1
                prevCr <- false
            else
                prevCr <- (c = '\r')
        if extra = 0 then s
        else
            let chars = Array.zeroCreate<char> (s.Length + extra)
            let mutable o = 0
            prevCr <- false
            for i = 0 to s.Length - 1 do
                let c = s.[i]
                if c = '\n' && not prevCr then
                    chars.[o] <- '\r'
                    chars.[o + 1] <- '\n'
                    o <- o + 2
                    prevCr <- false
                else
                    chars.[o] <- c
                    o <- o + 1
                    prevCr <- (c = '\r')
            String(chars)

    type private ActiveChannel = {
        LocalId: uint32
        RemoteId: uint32
        mutable LocalWindow: uint32
        mutable RemoteWindow: uint32
        RemoteMaxPkt: uint32
        mutable PtyRequested: bool
        mutable Started: bool
        mutable IsShell: bool
        mutable Stream: (unit -> string option) option
        mutable Pending: byte[]
        mutable PendingOff: int
        mutable EofSent: bool
        mutable CloseSent: bool
        mutable LineBuf: string
        mutable PrevCr: bool
        mutable EscState: int // 0 normal, 1 saw ESC, 2 inside CSI
    }

    let private sendChannelSlice (w: SessionWire) (ch: ActiveChannel) (data: byte[]) start limit : Result<unit, string> =
        let mutable off = start
        let mutable err : string option = None
        let maxChunk =
            let cap = min 4096 (int ch.RemoteMaxPkt)
            if cap > 0 then cap else 1024
        while err.IsNone && off < limit do
            let avail = min (limit - off) maxChunk
            if ch.RemoteWindow = 0u then
                // Peer window exhausted; wait for WINDOW_ADJUST without busy-spinning.
                match recvMsgWithPayload w with
                | Error e -> err <- Some e
                | Ok (ChannelWindowAdjust (_, add), _) ->
                    let next = uint64 ch.RemoteWindow + uint64 add
                    ch.RemoteWindow <- if next > 0xFFFFFFFFUL then 0xFFFFFFFFu else uint32 next
                | Ok (ChannelClose _, _) ->
                    err <- Some "channel closed"
                | Ok (Disconnect (_, desc, _), _) ->
                    err <- Some ("disconnect: " + desc)
                | Ok _ -> ()
            else
                let n = int (min (uint32 avail) ch.RemoteWindow)
                let chunk =
                    if off = 0 && n = data.Length then data
                    else
                        let slice = Array.zeroCreate<byte> n
                        copySlice data off slice 0 n
                        slice
                match sendMsg w (ChannelData(ch.RemoteId, chunk)) with
                | Error e -> err <- Some e
                | Ok () ->
                    ch.RemoteWindow <- ch.RemoteWindow - uint32 n
                    off <- off + n
        match err with
        | Some e -> Error e
        | None -> Ok ()

    let private sendChannelBytes (w: SessionWire) (ch: ActiveChannel) (data: byte[]) =
        sendChannelSlice w ch data 0 data.Length

    // A streaming command yields at packet boundaries, including when the peer
    // window is full: the normal connection loop still handles input and rekey.
    let private nextMessage (w: SessionWire) (active: ActiveChannel option) =
        let mutable err = None
        match active with
        | Some ch when not ch.CloseSent ->
            match ch.Stream with
            | Some next ->
                let mutable sending = true
                while sending && err.IsNone && ch.RemoteWindow > 0u do
                    if ch.PendingOff = ch.Pending.Length then
                        match next () with
                        | None -> sending <- false
                        | Some text ->
                            ch.Pending <- utf8Encode (if ch.PtyRequested then normalizeCrlf text else text)
                            ch.PendingOff <- 0
                    if sending then
                        let len = min ch.RemoteWindow (uint32 (ch.Pending.Length - ch.PendingOff))
                        let limit = ch.PendingOff + int len
                        match sendChannelSlice w ch ch.Pending ch.PendingOff limit with
                        | Error e -> err <- Some e
                        | Ok () -> ch.PendingOff <- limit
            | None -> ()
        | _ -> ()
        match err with
        | Some e -> Error e
        | None -> recvMsgWithPayload w

    let private stopStream (ch: ActiveChannel) =
        ch.Stream <- None
        ch.Pending <- [||]
        ch.PendingOff <- 0

    let private sendChannelText (w: SessionWire) (ch: ActiveChannel) (text: string) : Result<unit, string> =
        if text.Length = 0 then Ok ()
        else
            let formatted = if ch.PtyRequested then normalizeCrlf text else text
            sendChannelBytes w ch (utf8Encode formatted)

    let private finishChannel (w: SessionWire) (ch: ActiveChannel) (exitCode: int) : Result<unit, string> =
        let statusData = Packet.buildChannelRequestData (ExitStatus (uint32 exitCode))
        match sendMsg w (ChannelRequest(ch.RemoteId, "exit-status", false, statusData)) with
        | Error e -> Error e
        | Ok () ->
            let eofRes =
                if ch.EofSent then Ok ()
                else
                    ch.EofSent <- true
                    sendMsg w (ChannelEof ch.RemoteId)
            match eofRes with
            | Error e -> Error e
            | Ok () ->
                if ch.CloseSent then Ok ()
                else
                    ch.CloseSent <- true
                    sendMsg w (ChannelClose ch.RemoteId)

    let private handleShellInput
        (w: SessionWire)
        (cfg: RbtServerConfig)
        (cbs: RbtServerCallbacks)
        (tryStream: string -> (unit -> string option) option)
        (ch: ActiveChannel)
        (data: byte[]) : Result<bool, string> =
        // Returns Ok true if channel should close
        let mutable shouldClose = false
        let mutable err : string option = None
        let mutable i = 0
        while not shouldClose && err.IsNone && i < data.Length do
            let b = data.[i]
            i <- i + 1
            if ch.Stream.IsSome && b <> 0x03uy && b <> 0x04uy then ()
            elif ch.EscState = 1 then
                if b = byte '[' then ch.EscState <- 2
                else ch.EscState <- 0
            elif ch.EscState = 2 then
                // CSI final byte is in 0x40..0x7E
                if b >= 0x40uy && b <= 0x7Euy then ch.EscState <- 0
            elif b = 0x1Buy then
                ch.EscState <- 1
            elif b = 0x03uy then // Ctrl-C
                stopStream ch
                ch.LineBuf <- ""
                ch.PrevCr <- false
                match sendChannelText w ch ("^C\n" + cfg.Prompt) with
                | Error e -> err <- Some e
                | Ok () -> ()
            elif b = 0x04uy then // Ctrl-D
                if ch.LineBuf.Length = 0 then
                    sendChannelText w ch "\n" |> ignore
                    match finishChannel w ch 0 with
                    | Error e -> err <- Some e
                    | Ok () -> shouldClose <- true
            elif b = 0x7Fuy || b = 0x08uy then // Backspace / DEL
                if ch.LineBuf.Length > 0 then
                    ch.LineBuf <- ch.LineBuf.Substring(0, ch.LineBuf.Length - 1)
                    match sendChannelBytes w ch [| 0x08uy; 0x20uy; 0x08uy |] with
                    | Error e -> err <- Some e
                    | Ok () -> ()
            elif b = 0x0Duy || b = 0x0Auy then
                if b = 0x0Auy && ch.PrevCr then
                    ch.PrevCr <- false
                else
                    ch.PrevCr <- (b = 0x0Duy)
                    let line = ch.LineBuf
                    ch.LineBuf <- ""
                    match sendChannelText w ch "\n" with
                    | Error e -> err <- Some e
                    | Ok () ->
                        ch.Stream <- tryStream line
                        let (output, doExit) = if ch.Stream.IsSome then ("", false) else cbs.EvalLine line
                        let outRes =
                            if output.Length > 0 then sendChannelText w ch output
                            else Ok ()
                        match outRes with
                        | Error e -> err <- Some e
                        | Ok () ->
                            if doExit then
                                match finishChannel w ch 0 with
                                | Error e -> err <- Some e
                                | Ok () -> shouldClose <- true
                            elif ch.Stream.IsNone then
                                match sendChannelText w ch cfg.Prompt with
                                | Error e -> err <- Some e
                                | Ok () -> ()
            elif b >= 0x20uy && b <= 0x7Euy then
                ch.PrevCr <- false
                if ch.LineBuf.Length < 1024 then
                    ch.LineBuf <- ch.LineBuf + asciiString [| b |] 0 1
                    match sendChannelBytes w ch [| b |] with
                    | Error e -> err <- Some e
                    | Ok () -> ()
            else
                ch.PrevCr <- false
        match err with
        | Some e -> Error e
        | None -> Ok shouldClose

    let private runConnectionLoop (w: SessionWire) (cfg: RbtServerConfig) (cbs: RbtServerCallbacks) (tryStream: string -> (unit -> string option) option) : Result<unit, string> =
        let initialWindow = 65536u
        let mutable active : ActiveChannel option = None
        let mutable done_ = false
        let mutable err : string option = None
        while not done_ && err.IsNone do
            match nextMessage w active with
            | Error e ->
                if active.IsSome && e = "eof" then done_ <- true
                else err <- Some e
            | Ok (Disconnect _, _) ->
                done_ <- true
            | Ok (KexInit _ as ck, ckp) ->
                match performKex w cfg (Some (ck, ckp)) with
                | Error e -> err <- Some e
                | Ok () -> ()
            | Ok (GlobalRequest (_, wantReply, _), _) ->
                if wantReply then
                    match sendMsg w RequestFailure with
                    | Error e -> err <- Some e
                    | Ok () -> ()
            | Ok (ChannelOpen (chanType, senderChan, initWin, maxPkt, _), _) ->
                if chanType <> "session" then
                    sendMsg w (ChannelOpenFailure(senderChan, 3u, "unknown channel type", "")) |> ignore
                elif active.IsSome then
                    sendMsg w (ChannelOpenFailure(senderChan, 4u, "session already open", "")) |> ignore
                else
                    let ch = {
                        LocalId = 0u
                        RemoteId = senderChan
                        LocalWindow = initialWindow
                        RemoteWindow = initWin
                        RemoteMaxPkt = maxPkt
                        PtyRequested = false
                        Started = false
                        IsShell = false
                        Stream = None
                        Pending = [||]
                        PendingOff = 0
                        EofSent = false
                        CloseSent = false
                        LineBuf = ""
                        PrevCr = false
                        EscState = 0
                    }
                    active <- Some ch
                    match sendMsg w (ChannelOpenConfirmation(senderChan, ch.LocalId, initialWindow, Constants.DefaultMaxPacketSize, [||])) with
                    | Error e -> err <- Some e
                    | Ok () -> ()
            | Ok (ChannelWindowAdjust (_, bytesToAdd), _) ->
                match active with
                | Some ch ->
                    let next = uint64 ch.RemoteWindow + uint64 bytesToAdd
                    ch.RemoteWindow <- if next > 0xFFFFFFFFUL then 0xFFFFFFFFu else uint32 next
                | None -> ()
            | Ok (ChannelRequest (_, reqType, wantReply, reqData), _) ->
                match active with
                | None -> ()
                | Some ch ->
                    let parsed =
                        try Ok (Packet.parseChannelRequest reqType reqData)
                        with _ -> Error "bad channel request"
                    match parsed with
                    | Error _ ->
                        if wantReply then sendMsg w (ChannelFailure ch.RemoteId) |> ignore
                    | Ok (PtyReq _) ->
                        ch.PtyRequested <- true
                        if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) |> ignore
                    | Ok (WindowChange _) ->
                        if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) |> ignore
                    | Ok (Unknown ("env", _)) ->
                        if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) |> ignore
                    | Ok (Signal "INT") when ch.Stream.IsSome && not ch.CloseSent ->
                        stopStream ch
                        if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) |> ignore
                        let result = if ch.IsShell then sendChannelText w ch ("^C\n" + cfg.Prompt) else finishChannel w ch 130
                        match result with
                        | Error e -> err <- Some e
                        | Ok () -> ()
                    | Ok Shell when not ch.Started ->
                        ch.Started <- true
                        ch.IsShell <- true
                        let replyRes = if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) else Ok ()
                        match replyRes with
                        | Error e -> err <- Some e
                        | Ok () ->
                            match sendChannelText w ch (cfg.Banner + cfg.Prompt) with
                            | Error e -> err <- Some e
                            | Ok () -> ()
                    | Ok (Exec cmd) when not ch.Started ->
                        ch.Started <- true
                        ch.IsShell <- false
                        let replyRes = if wantReply then sendMsg w (ChannelSuccess ch.RemoteId) else Ok ()
                        match replyRes with
                        | Error e -> err <- Some e
                        | Ok () ->
                            ch.Stream <- tryStream cmd
                            if ch.Stream.IsNone then
                                let (output, exitCode) = cbs.EvalExec cmd
                                let outRes = if output.Length > 0 then sendChannelText w ch output else Ok ()
                                match outRes with
                                | Error e -> err <- Some e
                                | Ok () ->
                                    match finishChannel w ch exitCode with
                                    | Error e -> err <- Some e
                                    | Ok () -> ()
                    | Ok _ ->
                        if wantReply then sendMsg w (ChannelFailure ch.RemoteId) |> ignore
            | Ok (ChannelData (_, data), _) ->
                match active with
                | None -> ()
                | Some ch ->
                    if ch.LocalWindow < uint32 data.Length then
                        ch.LocalWindow <- 0u
                    else
                        ch.LocalWindow <- ch.LocalWindow - uint32 data.Length
                    if ch.LocalWindow < (initialWindow / 2u) then
                        let add = initialWindow - ch.LocalWindow
                        ch.LocalWindow <- initialWindow
                        sendMsg w (ChannelWindowAdjust(ch.RemoteId, add)) |> ignore
                    if ch.IsShell && not ch.CloseSent then
                        match handleShellInput w cfg cbs tryStream ch data with
                        | Error e -> err <- Some e
                        | Ok true -> ()
                        | Ok false -> ()
                    elif ch.Stream.IsSome && not ch.CloseSent then
                        let mutable i = 0
                        while i < data.Length && data.[i] <> 0x03uy do i <- i + 1
                        if i < data.Length then
                            stopStream ch
                            match finishChannel w ch 130 with
                            | Error e -> err <- Some e
                            | Ok () -> ()
            | Ok (ChannelEof _, _) ->
                ()
            | Ok (ChannelClose _, _) ->
                match active with
                | Some ch ->
                    if not ch.CloseSent then
                        ch.CloseSent <- true
                        sendMsg w (ChannelClose ch.RemoteId) |> ignore
                    active <- None
                | None -> ()
            | Ok _ -> ()
        match err with
        | Some e -> Error e
        | None -> Ok ()

    /// After authentication, tryStream may claim a shell line or exec command.
    /// Its reader blocks until it has a nonempty batch or transport input is
    /// ready (None). Ctrl-C, INT, or channel close releases the reader.
    let runStreamingSession (io: RbtSshTransport) (cfg: RbtServerConfig) (cbs: RbtServerCallbacks) (tryStream: string -> (unit -> string option) option) : Result<string, string> =
        let w = {
            Io = io
            ServerVersion = cfg.ServerVersion
            ClientVersion = ""
            Encrypted = false
            C2sSeq = 0u
            S2cSeq = 0u
            C2sIv = [||]
            S2cIv = [||]
            C2sEncKey = [||]
            S2cEncKey = [||]
            C2sMacKey = [||]
            S2cMacKey = [||]
            SessionId = None
            RxBuf = Array.zeroCreate<byte> 512
            RxOff = 0
            RxLen = 0
            PktBuf = Array.zeroCreate<byte> 4096
            TxBuf = Array.zeroCreate<byte> 4096
#if !RBT
            C2sCipher = None
            S2cCipher = None
            C2sHmac = None
            S2cHmac = None
#endif
        }
        try
            match exchangeVersions w with
            | Error e -> Error e
            | Ok () ->
                match performKex w cfg None with
                | Error e -> Error e
                | Ok () ->
                    match runAuth w cfg with
                    | Error e -> Error e
                    | Ok user ->
                        match runConnectionLoop w cfg cbs tryStream with
                        | Error e -> Error e
                        | Ok () -> Ok user
        finally
            disposeWireCrypto w
            io.Close ()

    /// Run a complete synchronous SSH-2 server session and close `io`.
    let runSession (io: RbtSshTransport) (cfg: RbtServerConfig) (cbs: RbtServerCallbacks) : Result<string, string> =
        runStreamingSession io cfg cbs (fun _ -> None)
