namespace Rbt.Ssh

#if RBT
open System

/// Native rbt-crypto backend supplied explicitly by the host runtime (e.g. rbt-os
/// crypto_* intrinsics or Rbt.Crypto.Primitives). Hash algorithm IDs match rbt-crypto:
/// 1 = SHA-1, 2 = SHA-224, 3 = SHA-256, 4 = SHA-384, 5 = SHA-512.
type RbtCryptoBackend = {
    RandomBytes: int -> byte[]
    Hash: int -> byte[] -> byte[]
    HmacSha256: byte[] -> byte[] -> byte[]
    FixedTimeEquals: byte[] -> byte[] -> bool
    Aes256Ctr: byte[] -> byte[] -> byte[] -> byte[]
    X25519Base: byte[] -> byte[] option
    X25519: byte[] -> byte[] -> byte[] option
    Ed25519PublicKey: byte[] -> byte[] option
    Ed25519Sign: byte[] -> byte[] -> byte[] option
    Ed25519Verify: byte[] -> byte[] -> byte[] -> bool
    RsaPkcs1Verify: byte[] -> byte[] -> int -> byte[] -> int -> bool
}

/// Minimal RSA public/private parameter holder when System.Security.Cryptography is absent.
type RsaKeyParameters = {
    Exponent: byte[]
    Modulus: byte[]
}

module Crypto =
    let mutable private activeBackend : RbtCryptoBackend option = None

    /// Install the rbt-crypto backend used by SSH operations under #if RBT.
    let installRbtBackend (backend: RbtCryptoBackend) =
        activeBackend <- Some backend

    let private requireBackend () =
        match activeBackend with
        | Some b -> b
        | None -> failwith "Rbt.Ssh.Crypto: rbt-crypto backend not installed (call Crypto.installRbtBackend)"

    let private writeUInt32BE (v: uint32) =
        [| byte (v >>> 24); byte (v >>> 16); byte (v >>> 8); byte v |]

    let private tryReadUInt32BE (buf: byte[]) (offset: int) : uint32 option =
        if isNull buf || offset < 0 || int64 offset + 4L > int64 buf.Length then
            Option.None
        else
            let v =
                ((uint32 buf.[offset]) <<< 24)
                ||| ((uint32 buf.[offset + 1]) <<< 16)
                ||| ((uint32 buf.[offset + 2]) <<< 8)
                ||| (uint32 buf.[offset + 3])
            Option.Some v

    let private tryReadLengthPrefixed (buf: byte[]) (offset: int) : (byte[] * int) option =
        match tryReadUInt32BE buf offset with
        | Option.None -> Option.None
        | Option.Some ulen ->
            let len64 = int64 ulen
            let start64 = int64 offset + 4L
            let end64 = start64 + len64
            if len64 > int64 Int32.MaxValue || end64 > int64 buf.Length then
                Option.None
            else
                let len = int len64
                let start = int start64
                let out = Array.zeroCreate<byte> len
                for i = 0 to len - 1 do
                    out.[i] <- buf.[start + i]
                Option.Some(out, int end64)

    let private tryReadPositiveMpint (buf: byte[]) (offset: int) : (byte[] * int) option =
        match tryReadLengthPrefixed buf offset with
        | Option.None -> Option.None
        | Option.Some(raw, nextOffset) ->
            if raw.Length = 0 then Option.None
            elif (raw.[0] &&& 0x80uy) <> 0uy then Option.None
            elif raw.[0] = 0uy then
                if raw.Length < 2 || (raw.[1] &&& 0x80uy) = 0uy then Option.None
                else Option.Some(raw.[1..], nextOffset)
            else
                Option.Some(raw, nextOffset)

    let private isAllZeroConstantTime (bytes: byte[]) =
        let mutable acc = 0uy
        for i = 0 to bytes.Length - 1 do
            acc <- acc ||| bytes.[i]
        acc = 0uy

    let private asciiBytes (s: string) =
        let out = Array.zeroCreate<byte> s.Length
        for i = 0 to s.Length - 1 do
            out.[i] <- byte (int s.[i] &&& 0x7F)
        out

    let private asciiString (buf: byte[]) (offset: int) (count: int) =
        let chars = Array.zeroCreate<char> count
        for i = 0 to count - 1 do
            chars.[i] <- char buf.[offset + i]
        String(chars)

    // Curve25519 key exchange backed by rbt-crypto X25519
    let generateCurve25519KeyPair () =
        let b = requireBackend ()
        let privateKey = b.RandomBytes 32
        match b.X25519Base privateKey with
        | Some publicKey -> (publicKey, privateKey)
        | None -> failwith "Rbt.Ssh.Crypto: x25519 base multiplication failed"

    let computeCurve25519SharedSecret (privateKey: byte[]) (peerPublicKey: byte[]) =
        let b = requireBackend ()
        if isNull privateKey || isNull peerPublicKey || privateKey.Length <> 32 || peerPublicKey.Length <> 32 then
            Option.None
        else
            match b.X25519 privateKey peerPublicKey with
            | Option.Some secret when secret.Length = 32 && not (isAllZeroConstantTime secret) ->
                Option.Some secret
            | _ ->
                Option.None

    // Ed25519 operations backed by rbt-crypto
    let generateEd25519KeyPair () =
        let b = requireBackend ()
        let privateKey = b.RandomBytes 32
        match b.Ed25519PublicKey privateKey with
        | Some publicKey -> (publicKey, privateKey)
        | None -> failwith "Rbt.Ssh.Crypto: ed25519 pubkey derivation failed"

    let signEd25519 (privateKey: byte[]) (data: byte[]) =
        let b = requireBackend ()
        match b.Ed25519Sign privateKey data with
        | Some signature -> signature
        | None -> failwith "Rbt.Ssh.Crypto: ed25519 signing failed"

    let verifyEd25519 (publicKey: byte[]) (data: byte[]) (signature: byte[]) =
        let b = requireBackend ()
        b.Ed25519Verify publicKey data signature

    // RSA PKCS#1 verification backed by rbt-crypto (RSA keygen/signing not supported in RBT target)
    let generateRsaKeyPair (_keySizeBits: int) : byte[] * RsaKeyParameters =
        failwith "Rbt.Ssh.Crypto: RSA key generation unavailable under #if RBT; use Ed25519"

    let signRsaSha256 (_parameters: RsaKeyParameters) (_data: byte[]) : byte[] =
        failwith "Rbt.Ssh.Crypto: RSA signing unavailable under #if RBT; use Ed25519"

    let signRsaSha512 (_parameters: RsaKeyParameters) (_data: byte[]) : byte[] =
        failwith "Rbt.Ssh.Crypto: RSA signing unavailable under #if RBT; use Ed25519"

    // AES-256-CTR backed by rbt-crypto
    let aesCtrTransform (key: byte[]) (iv: byte[]) (data: byte[]) =
        (requireBackend ()).Aes256Ctr key iv data

    let aes256CtrEncrypt = aesCtrTransform
    let aes256CtrDecrypt = aesCtrTransform

    // HMAC-SHA2-256 backed by rbt-crypto
    let hmacSha256 (key: byte[]) (data: byte[]) =
        (requireBackend ()).HmacSha256 key data

    let verifyHmacSha256 (key: byte[]) (data: byte[]) (mac: byte[]) =
        let b = requireBackend ()
        let computed = b.HmacSha256 key data
        computed.Length = mac.Length && b.FixedTimeEquals computed mac

    // SHA-256 hash (rbt-crypto hash alg 3)
    let sha256 (data: byte[]) =
        (requireBackend ()).Hash 3 data

    // Random bytes generation backed by rbt-crypto CSPRNG (RDSEED/RDRAND)
    let randomBytes (count: int) =
        (requireBackend ()).RandomBytes count

    /// Encode a non-negative big-endian integer as a canonical SSH mpint.
    let encodePositiveMpint (value: byte[]) =
        let mutable start = 0
        while start < value.Length && value.[start] = 0uy do
            start <- start + 1
        let padding = start < value.Length && (value.[start] &&& 0x80uy) <> 0uy
        let length = value.Length - start + (if padding then 1 else 0)
        let encoded = Array.zeroCreate<byte> (4 + length)
        encoded.[0] <- byte (length >>> 24)
        encoded.[1] <- byte (length >>> 16)
        encoded.[2] <- byte (length >>> 8)
        encoded.[3] <- byte length
        let dstOff = 4 + (if padding then 1 else 0)
        for i = 0 to value.Length - start - 1 do
            encoded.[dstOff + i] <- value.[start + i]
        encoded

    // SSH key derivation (RFC 4253 section 7.2)
    let deriveKey (sharedSecret: byte[]) (exchangeHash: byte[]) (sessionId: byte[]) (keyChar: char) (keyLength: int) =
        let kMpint = encodePositiveMpint sharedSecret
        let baseInput = Array.concat [|
            kMpint
            exchangeHash
            [| byte keyChar |]
            sessionId
        |]
        let mutable key = sha256 baseInput
        while key.Length < keyLength do
            let extendInput = Array.concat [|
                kMpint
                exchangeHash
                key
            |]
            key <- Array.append key (sha256 extendInput)
        key.[0..keyLength-1]

    // Derive all session keys
    let deriveAllKeys (sharedSecret: byte[]) (exchangeHash: byte[]) (sessionId: byte[]) : DerivedKeys =
        {
            ClientToServerIV = deriveKey sharedSecret exchangeHash sessionId 'A' Constants.IvLength
            ServerToClientIV = deriveKey sharedSecret exchangeHash sessionId 'B' Constants.IvLength
            ClientToServerEncryptionKey = deriveKey sharedSecret exchangeHash sessionId 'C' Constants.AesKeyLength
            ServerToClientEncryptionKey = deriveKey sharedSecret exchangeHash sessionId 'D' Constants.AesKeyLength
            ClientToServerMacKey = deriveKey sharedSecret exchangeHash sessionId 'E' Constants.MacLength
            ServerToClientMacKey = deriveKey sharedSecret exchangeHash sessionId 'F' Constants.MacLength
        }

    // Build SSH Ed25519 public key blob: string "ssh-ed25519" || string public_key
    let buildEd25519PublicKeyBlob (publicKey: byte[]) =
        let algorithmName = asciiBytes "ssh-ed25519"
        Array.concat [|
            writeUInt32BE (uint32 algorithmName.Length)
            algorithmName
            writeUInt32BE (uint32 publicKey.Length)
            publicKey
        |]

    // Build SSH RSA public key blob: string "ssh-rsa" || mpint e || mpint n
    let buildRsaPublicKeyBlob (parameters: RsaKeyParameters) =
        let algorithmName = asciiBytes "ssh-rsa"
        let encodeMpint (value: byte[]) =
            let mutable startIdx = 0
            while startIdx < value.Length - 1 && value.[startIdx] = 0uy do
                startIdx <- startIdx + 1
            let trimmed = value.[startIdx..]
            let needsPadding = trimmed.Length > 0 && (trimmed.[0] &&& 0x80uy) <> 0uy
            let mpint = if needsPadding then Array.append [| 0uy |] trimmed else trimmed
            Array.append (writeUInt32BE (uint32 mpint.Length)) mpint
        Array.concat [|
            writeUInt32BE (uint32 algorithmName.Length)
            algorithmName
            encodeMpint parameters.Exponent
            encodeMpint parameters.Modulus
        |]

    // Build SSH Ed25519 signature blob
    let buildEd25519SignatureBlob (signature: byte[]) =
        let algorithmName = asciiBytes "ssh-ed25519"
        Array.concat [|
            writeUInt32BE (uint32 algorithmName.Length)
            algorithmName
            writeUInt32BE (uint32 signature.Length)
            signature
        |]

    // Build SSH RSA signature blob
    let buildRsaSignatureBlob (algorithmName: string) (signature: byte[]) =
        let algorithmNameBytes = asciiBytes algorithmName
        Array.concat [|
            writeUInt32BE (uint32 algorithmNameBytes.Length)
            algorithmNameBytes
            writeUInt32BE (uint32 signature.Length)
            signature
        |]

    let createEd25519HostKey () =
        let (publicKey, privateKey) = generateEd25519KeyPair ()
        {
            KeyType = HostKeyType.Ed25519
            PublicKeyBlob = buildEd25519PublicKeyBlob publicKey
            PrivateKey = (publicKey, privateKey) :> obj
        }

    let createRsaHostKey (keySizeBits: int) =
        let (_, parameters) = generateRsaKeyPair keySizeBits
        {
            KeyType = HostKeyType.Rsa
            PublicKeyBlob = buildRsaPublicKeyBlob parameters
            PrivateKey = parameters :> obj
        }

    let signWithHostKey (hostKey: HostKey) (data: byte[]) (algorithmHint: string option) =
        match hostKey.KeyType with
        | HostKeyType.Ed25519 ->
            let (_, privateKey) = hostKey.PrivateKey :?> (byte[] * byte[])
            let signature = signEd25519 privateKey data
            buildEd25519SignatureBlob signature
        | HostKeyType.Rsa ->
            let parameters = hostKey.PrivateKey :?> RsaKeyParameters
            let useAlgorithm = defaultArg algorithmHint Algorithms.HOSTKEY_RSA_SHA2_256
            match useAlgorithm with
            | alg when alg = Algorithms.HOSTKEY_RSA_SHA2_512 ->
                buildRsaSignatureBlob "rsa-sha2-512" (signRsaSha512 parameters data)
            | _ ->
                buildRsaSignatureBlob "rsa-sha2-256" (signRsaSha256 parameters data)

    let parsePublicKeyBlob (blob: byte[]) =
        match tryReadLengthPrefixed blob 0 with
        | Option.None -> Option.None
        | Option.Some(algBytes, nextOffset) ->
            let algorithmName = asciiString algBytes 0 algBytes.Length
            let remainder = blob.[nextOffset..]
            Option.Some(algorithmName, remainder)

    let private parseRsaExponent (exponent: byte[]) =
        if exponent.Length = 0 || exponent.Length > 4 then
            Option.None
        else
            let mutable v = 0
            for i = 0 to exponent.Length - 1 do
                v <- (v <<< 8) ||| int exponent.[i]
            if v >= 3 && v % 2 = 1 then Option.Some v else Option.None

    let verifyPublicKeySignature (expectedAlgorithm: string) (publicKeyBlob: byte[]) (signatureBlob: byte[]) (data: byte[]) =
        match parsePublicKeyBlob publicKeyBlob, parsePublicKeyBlob signatureBlob with
        | Option.Some(keyAlg, keyData), Option.Some(sigAlg, sigData)
            when sigAlg = expectedAlgorithm &&
                 ((keyAlg = "ssh-ed25519" && sigAlg = "ssh-ed25519") ||
                  (keyAlg = "ssh-rsa" && (sigAlg = "rsa-sha2-256" || sigAlg = "rsa-sha2-512"))) ->
            match tryReadLengthPrefixed sigData 0 with
            | Option.Some(signature, sigNext) when sigNext = sigData.Length ->
                match keyAlg with
                | "ssh-ed25519" ->
                    match tryReadLengthPrefixed keyData 0 with
                    | Option.Some(rawKey, keyNext) when keyNext = keyData.Length && rawKey.Length = 32 && signature.Length = 64 ->
                        verifyEd25519 rawKey data signature
                    | _ -> false
                | "ssh-rsa" ->
                    match tryReadPositiveMpint keyData 0 with
                    | Option.None -> false
                    | Option.Some(exponent, nextOffset) ->
                        match tryReadPositiveMpint keyData nextOffset, parseRsaExponent exponent with
                        | Option.Some(modulus, endOffset), Option.Some expInt when endOffset = keyData.Length ->
                            let b = requireBackend ()
                            let hashAlg =
                                match sigAlg with
                                | "rsa-sha2-512" -> 5
                                | "rsa-sha2-256" -> 3
                                | _ -> 0
                            if hashAlg = 0 then false
                            else
                                let digest = b.Hash hashAlg data
                                b.RsaPkcs1Verify signature modulus expInt digest hashAlg
                        | _ -> false
                | _ -> false
            | _ -> false
        | _ -> false
#else
open System
open System.Security.Cryptography
open NSec.Cryptography
open Org.BouncyCastle.Crypto.Agreement
open Org.BouncyCastle.Crypto.Generators
open Org.BouncyCastle.Crypto.Parameters
open Org.BouncyCastle.Security

module Crypto =

    // Curve25519 key exchange using BouncyCastle
    let generateCurve25519KeyPair () =
        let generator = X25519KeyPairGenerator()
        generator.Init(X25519KeyGenerationParameters(SecureRandom()))
        let keyPair = generator.GenerateKeyPair()
        let publicKey = (keyPair.Public :?> X25519PublicKeyParameters).GetEncoded()
        let privateKey = (keyPair.Private :?> X25519PrivateKeyParameters).GetEncoded()
        (publicKey, privateKey)

    let private isAllZeroConstantTime (bytes: byte[]) =
        let mutable acc = 0uy
        for i = 0 to bytes.Length - 1 do
            acc <- acc ||| bytes.[i]
        acc = 0uy

    let computeCurve25519SharedSecret (privateKey: byte[]) (peerPublicKey: byte[]) =
        if isNull privateKey || isNull peerPublicKey || privateKey.Length <> 32 || peerPublicKey.Length <> 32 then
            Option.None
        else
            try
                let privKeyParams = X25519PrivateKeyParameters(privateKey, 0)
                let pubKeyParams = X25519PublicKeyParameters(peerPublicKey, 0)
                let agreement = X25519Agreement()
                agreement.Init(privKeyParams)
                let sharedSecret = Array.zeroCreate<byte> agreement.AgreementSize
                agreement.CalculateAgreement(pubKeyParams, sharedSecret, 0)
                if sharedSecret.Length <> 32 || isAllZeroConstantTime sharedSecret then
                    Option.None
                else
                    Option.Some(sharedSecret)
            with _ ->
                Option.None

    // Ed25519 operations using NSec
    let generateEd25519KeyPair () =
        let algorithm = SignatureAlgorithm.Ed25519
        let creationParams = KeyCreationParameters(ExportPolicy = KeyExportPolicies.AllowPlaintextExport)
        use key = Key.Create(algorithm, &creationParams)
        let publicKey = key.Export(KeyBlobFormat.RawPublicKey)
        let privateKey = key.Export(KeyBlobFormat.RawPrivateKey)
        (publicKey, privateKey)

    let signEd25519 (privateKey: byte[]) (data: byte[]) =
        let algorithm = SignatureAlgorithm.Ed25519
        use key = Key.Import(algorithm, privateKey, KeyBlobFormat.RawPrivateKey)
        algorithm.Sign(key, data)

    let verifyEd25519 (publicKey: byte[]) (data: byte[]) (signature: byte[]) =
        let algorithm = SignatureAlgorithm.Ed25519
        let pubKey = PublicKey.Import(algorithm, publicKey, KeyBlobFormat.RawPublicKey)
        algorithm.Verify(pubKey, data, signature)

    // RSA operations using System.Security.Cryptography
    let generateRsaKeyPair (keySizeBits: int) =
        use rsa = RSA.Create(keySizeBits)
        let parameters = rsa.ExportParameters(true)
        (rsa.ExportRSAPublicKey(), parameters)

    let signRsaSha256 (parameters: RSAParameters) (data: byte[]) =
        use rsa = RSA.Create()
        rsa.ImportParameters(parameters)
        rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)

    let signRsaSha512 (parameters: RSAParameters) (data: byte[]) =
        use rsa = RSA.Create()
        rsa.ImportParameters(parameters)
        rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)

    let verifyRsaSha1 (publicKeyBlob: byte[]) (data: byte[]) (signature: byte[]) =
        use rsa = RSA.Create()
        let mutable bytesRead = 0
        rsa.ImportRSAPublicKey(ReadOnlySpan(publicKeyBlob), &bytesRead)
        rsa.VerifyData(data, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)

    let verifyRsaSha256 (publicKeyBlob: byte[]) (data: byte[]) (signature: byte[]) =
        use rsa = RSA.Create()
        let mutable bytesRead = 0
        rsa.ImportRSAPublicKey(ReadOnlySpan(publicKeyBlob), &bytesRead)
        rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)

    let verifyRsaSha512 (publicKeyBlob: byte[]) (data: byte[]) (signature: byte[]) =
        use rsa = RSA.Create()
        let mutable bytesRead = 0
        rsa.ImportRSAPublicKey(ReadOnlySpan(publicKeyBlob), &bytesRead)
        rsa.VerifyData(data, signature, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)

    let mutable private aesCreateCount = 0L

    /// Total number of Aes.Create() instances constructed (diagnostic counter).
    let getAesCreateCount () = System.Threading.Interlocked.Read(&aesCreateCount)

    /// Reset diagnostic Aes.Create() counter.
    let resetAesCreateCount () = System.Threading.Interlocked.Exchange(&aesCreateCount, 0L) |> ignore

    /// Persistent AES-256-CTR cipher instance that caches the Aes object and
    /// ECB encryptor across all blocks and packets, encrypting/decrypting in-place
    /// with zero per-block or per-packet Aes.Create() allocations.
    type Aes256CtrCipher(key: byte[]) =
        let aes =
            System.Threading.Interlocked.Increment(&aesCreateCount) |> ignore
            let a = Aes.Create()
            a.Key <- key
            a.Mode <- CipherMode.ECB
            a.Padding <- PaddingMode.None
            a
        let encryptor = aes.CreateEncryptor()
        let keystream = Array.zeroCreate<byte> 16
        let mutable disposed = false

        let incrementCounter (counter: byte[]) =
            let mutable carry = 1
            for i = 15 downto 0 do
                if carry > 0 then
                    let sum = int counter.[i] + carry
                    counter.[i] <- byte (sum &&& 0xFF)
                    carry <- sum >>> 8

        /// Encrypt or decrypt `data.[offset .. offset + length - 1]` in-place,
        /// advancing `iv` in-place by ceil(length / 16) blocks.
        member _.TransformInPlace(iv: byte[], data: byte[], offset: int, length: int) =
            let mutable pos = 0
            while pos < length do
                let blockLen = min 16 (length - pos)
                encryptor.TransformBlock(iv, 0, 16, keystream, 0) |> ignore
                for i = 0 to blockLen - 1 do
                    data.[offset + pos + i] <- data.[offset + pos + i] ^^^ keystream.[i]
                incrementCounter iv
                pos <- pos + 16

        interface IDisposable with
            member _.Dispose() =
                if not disposed then
                    disposed <- true
                    CryptographicOperations.ZeroMemory(Span<byte>(keystream))
                    encryptor.Dispose()
                    aes.Dispose()

    /// Persistent incremental HMAC-SHA2-256 instance avoiding per-packet
    /// HMACSHA256 allocation and `Array.append seqBytes packet` payload copies.
    type IncrementalHmacSha256(key: byte[]) =
        let hasher = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key)
        let seqBuf = Array.zeroCreate<byte> 4
        let macScratch = Array.zeroCreate<byte> 32
        let mutable disposed = false

        let writeSeq (seq: uint32) =
            seqBuf.[0] <- byte (seq >>> 24)
            seqBuf.[1] <- byte (seq >>> 16)
            seqBuf.[2] <- byte (seq >>> 8)
            seqBuf.[3] <- byte seq

        /// Compute HMAC-SHA256(seq || packetBuf[packetOff..packetOff+packetLen-1])
        /// directly into dst[dstOff..dstOff+31] with zero payload copy.
        member _.ComputePacketMac(seq: uint32, packetBuf: byte[], packetOff: int, packetLen: int, dst: byte[], dstOff: int) =
            writeSeq seq
            hasher.AppendData(ReadOnlySpan<byte>(seqBuf, 0, 4))
            hasher.AppendData(ReadOnlySpan<byte>(packetBuf, packetOff, packetLen))
            let mutable written = 0
            if not (hasher.TryGetHashAndReset(Span<byte>(dst, dstOff, 32), &written)) || written <> 32 then
                failwith "HMAC-SHA256 output buffer size mismatch"

        /// Verify HMAC-SHA256(seq || packetBuf[packetOff..packetOff+packetLen-1])
        /// against expectedMac in constant time with zero payload copy.
        member _.VerifyPacketMac(seq: uint32, packetBuf: byte[], packetOff: int, packetLen: int, expectedMac: ReadOnlySpan<byte>) =
            if expectedMac.Length <> 32 then false
            else
                writeSeq seq
                hasher.AppendData(ReadOnlySpan<byte>(seqBuf, 0, 4))
                hasher.AppendData(ReadOnlySpan<byte>(packetBuf, packetOff, packetLen))
                let mutable written = 0
                if not (hasher.TryGetHashAndReset(Span<byte>(macScratch, 0, 32), &written)) || written <> 32 then
                    false
                else
                    CryptographicOperations.FixedTimeEquals(ReadOnlySpan<byte>(macScratch, 0, 32), expectedMac)

        interface IDisposable with
            member _.Dispose() =
                if not disposed then
                    disposed <- true
                    CryptographicOperations.ZeroMemory(Span<byte>(seqBuf))
                    CryptographicOperations.ZeroMemory(Span<byte>(macScratch))
                    hasher.Dispose()

    // AES-256-CTR encryption/decryption
    // CTR mode processes blocks by encrypting counter and XORing with plaintext
    let aesCtrTransform (key: byte[]) (iv: byte[]) (data: byte[]) =
        use cipher = new Aes256CtrCipher(key)
        let counter = Array.copy iv
        let output = Array.copy data
        cipher.TransformInPlace(counter, output, 0, output.Length)
        output

    // For CTR mode, encryption and decryption are the same operation
    let aes256CtrEncrypt = aesCtrTransform
    let aes256CtrDecrypt = aesCtrTransform

    // HMAC-SHA2-256
    let hmacSha256 (key: byte[]) (data: byte[]) =
        use hmac = new HMACSHA256(key)
        hmac.ComputeHash(data)

    let verifyHmacSha256 (key: byte[]) (data: byte[]) (mac: byte[]) =
        let computed = hmacSha256 key data
        CryptographicOperations.FixedTimeEquals(ReadOnlySpan(computed), ReadOnlySpan(mac))

    // SHA-256 hash
    let sha256 (data: byte[]) =
        use hasher = SHA256.Create()
        hasher.ComputeHash(data)

    // Random bytes generation
    let randomBytes (count: int) =
        let bytes = Array.zeroCreate<byte> count
        RandomNumberGenerator.Fill(Span(bytes))
        bytes

    /// Encode a non-negative big-endian integer as a canonical SSH mpint.
    let encodePositiveMpint (value: byte[]) =
        let mutable start = 0
        while start < value.Length && value.[start] = 0uy do
            start <- start + 1
        let padding = start < value.Length && (value.[start] &&& 0x80uy) <> 0uy
        let length = value.Length - start + (if padding then 1 else 0)
        let encoded = Array.zeroCreate<byte> (4 + length)
        encoded.[0] <- byte (length >>> 24)
        encoded.[1] <- byte (length >>> 16)
        encoded.[2] <- byte (length >>> 8)
        encoded.[3] <- byte length
        Array.Copy(value, start, encoded, 4 + (if padding then 1 else 0), value.Length - start)
        encoded

    // SSH key derivation (RFC 4253 section 7.2)
    // K || H || X || session_id, where X is a single character
    let deriveKey (sharedSecret: byte[]) (exchangeHash: byte[]) (sessionId: byte[]) (keyChar: char) (keyLength: int) =
        // Build the hash input: K (mpint) || H || char || session_id
        // For SSH, K is encoded as mpint
        let kMpint = encodePositiveMpint sharedSecret
        let baseInput = Array.concat [|
            kMpint
            exchangeHash
            [| byte keyChar |]
            sessionId
        |]

        let mutable key = sha256 baseInput

        // If we need more bytes, keep hashing K || H || K1 || K2 || ...
        while key.Length < keyLength do
            let extendInput = Array.concat [|
                kMpint
                exchangeHash
                key
            |]
            key <- Array.append key (sha256 extendInput)

        key.[0..keyLength-1]

    // Derive all session keys
    let deriveAllKeys (sharedSecret: byte[]) (exchangeHash: byte[]) (sessionId: byte[]) : DerivedKeys =
        {
            ClientToServerIV = deriveKey sharedSecret exchangeHash sessionId 'A' Constants.IvLength
            ServerToClientIV = deriveKey sharedSecret exchangeHash sessionId 'B' Constants.IvLength
            ClientToServerEncryptionKey = deriveKey sharedSecret exchangeHash sessionId 'C' Constants.AesKeyLength
            ServerToClientEncryptionKey = deriveKey sharedSecret exchangeHash sessionId 'D' Constants.AesKeyLength
            ClientToServerMacKey = deriveKey sharedSecret exchangeHash sessionId 'E' Constants.MacLength
            ServerToClientMacKey = deriveKey sharedSecret exchangeHash sessionId 'F' Constants.MacLength
        }

    // Build SSH Ed25519 public key blob
    // Format: string "ssh-ed25519" || string public_key
    let buildEd25519PublicKeyBlob (publicKey: byte[]) =
        let algorithmName = "ssh-ed25519"B
        let algorithmNameLen = BitConverter.GetBytes(uint32 algorithmName.Length)
        let publicKeyLen = BitConverter.GetBytes(uint32 publicKey.Length)
        if BitConverter.IsLittleEndian then
            Array.Reverse(algorithmNameLen)
            Array.Reverse(publicKeyLen)
        Array.concat [|
            algorithmNameLen
            algorithmName
            publicKeyLen
            publicKey
        |]

    // Build SSH RSA public key blob
    // Format: string "ssh-rsa" || mpint e || mpint n
    let buildRsaPublicKeyBlob (parameters: RSAParameters) =
        let algorithmName = "ssh-rsa"B
        let algorithmNameLen = BitConverter.GetBytes(uint32 algorithmName.Length)
        if BitConverter.IsLittleEndian then
            Array.Reverse(algorithmNameLen)

        // SSH uses big-endian integers, RSAParameters are already big-endian
        let encodeMpint (value: byte[]) =
            // Skip leading zeros but ensure we have at least one byte
            let mutable startIdx = 0
            while startIdx < value.Length - 1 && value.[startIdx] = 0uy do
                startIdx <- startIdx + 1
            let trimmed = value.[startIdx..]
            // Prepend 0x00 if MSB is set
            let needsPadding = trimmed.Length > 0 && (trimmed.[0] &&& 0x80uy) <> 0uy
            let mpint = if needsPadding then Array.append [| 0uy |] trimmed else trimmed
            let lenBytes = BitConverter.GetBytes(uint32 mpint.Length)
            if BitConverter.IsLittleEndian then
                Array.Reverse(lenBytes)
            Array.append lenBytes mpint

        let e = encodeMpint parameters.Exponent
        let n = encodeMpint parameters.Modulus

        Array.concat [|
            algorithmNameLen
            algorithmName
            e
            n
        |]

    // Build SSH Ed25519 signature blob
    // Format: string "ssh-ed25519" || string signature
    let buildEd25519SignatureBlob (signature: byte[]) =
        let algorithmName = "ssh-ed25519"B
        let algorithmNameLen = BitConverter.GetBytes(uint32 algorithmName.Length)
        let signatureLen = BitConverter.GetBytes(uint32 signature.Length)
        if BitConverter.IsLittleEndian then
            Array.Reverse(algorithmNameLen)
            Array.Reverse(signatureLen)
        Array.concat [|
            algorithmNameLen
            algorithmName
            signatureLen
            signature
        |]

    // Build SSH RSA signature blob
    let buildRsaSignatureBlob (algorithmName: string) (signature: byte[]) =
        let algorithmNameBytes = System.Text.Encoding.ASCII.GetBytes(algorithmName)
        let algorithmNameLen = BitConverter.GetBytes(uint32 algorithmNameBytes.Length)
        let signatureLen = BitConverter.GetBytes(uint32 signature.Length)
        if BitConverter.IsLittleEndian then
            Array.Reverse(algorithmNameLen)
            Array.Reverse(signatureLen)
        Array.concat [|
            algorithmNameLen
            algorithmNameBytes
            signatureLen
            signature
        |]

    // Create Ed25519 host key
    let createEd25519HostKey () =
        let (publicKey, privateKey) = generateEd25519KeyPair()
        {
            KeyType = HostKeyType.Ed25519
            PublicKeyBlob = buildEd25519PublicKeyBlob publicKey
            PrivateKey = (publicKey, privateKey) :> obj
        }

    // Create RSA host key
    let createRsaHostKey (keySizeBits: int) =
        let (_, parameters) = generateRsaKeyPair keySizeBits
        {
            KeyType = HostKeyType.Rsa
            PublicKeyBlob = buildRsaPublicKeyBlob parameters
            PrivateKey = parameters :> obj
        }

    // Sign with host key
    let signWithHostKey (hostKey: HostKey) (data: byte[]) (algorithmHint: string option) =
        match hostKey.KeyType with
        | HostKeyType.Ed25519 ->
            let (_, privateKey) = hostKey.PrivateKey :?> (byte[] * byte[])
            let signature = signEd25519 privateKey data
            buildEd25519SignatureBlob signature
        | HostKeyType.Rsa ->
            let parameters = hostKey.PrivateKey :?> RSAParameters
            let useAlgorithm = defaultArg algorithmHint Algorithms.HOSTKEY_RSA_SHA2_256
            match useAlgorithm with
            | alg when alg = Algorithms.HOSTKEY_RSA_SHA2_512 ->
                let signature = signRsaSha512 parameters data
                buildRsaSignatureBlob "rsa-sha2-512" signature
            | _ ->
                let signature = signRsaSha256 parameters data
                buildRsaSignatureBlob "rsa-sha2-256" signature

    let private tryReadUInt32BE (buf: byte[]) (offset: int) : uint32 option =
        if isNull buf || offset < 0 || int64 offset + 4L > int64 buf.Length then
            Option.None
        else
            let v =
                ((uint32 buf.[offset]) <<< 24)
                ||| ((uint32 buf.[offset + 1]) <<< 16)
                ||| ((uint32 buf.[offset + 2]) <<< 8)
                ||| (uint32 buf.[offset + 3])
            Option.Some v

    let private tryReadLengthPrefixed (buf: byte[]) (offset: int) : (byte[] * int) option =
        match tryReadUInt32BE buf offset with
        | Option.None -> Option.None
        | Option.Some ulen ->
            let len64 = int64 ulen
            let start64 = int64 offset + 4L
            let end64 = start64 + len64
            if len64 > int64 Int32.MaxValue || end64 > int64 buf.Length then
                Option.None
            else
                let len = int len64
                let start = int start64
                let out = Array.zeroCreate<byte> len
                if len > 0 then Array.Copy(buf, start, out, 0, len)
                Option.Some(out, int end64)

    let private tryReadPositiveMpint (buf: byte[]) (offset: int) : (byte[] * int) option =
        match tryReadLengthPrefixed buf offset with
        | Option.None -> Option.None
        | Option.Some(raw, nextOffset) ->
            if raw.Length = 0 then Option.None
            elif (raw.[0] &&& 0x80uy) <> 0uy then Option.None
            elif raw.[0] = 0uy then
                if raw.Length < 2 || (raw.[1] &&& 0x80uy) = 0uy then Option.None
                else Option.Some(raw.[1..], nextOffset)
            else
                Option.Some(raw, nextOffset)

    // Parse SSH public key blob to extract algorithm name and raw key data
    let parsePublicKeyBlob (blob: byte[]) =
        match tryReadLengthPrefixed blob 0 with
        | Option.None -> Option.None
        | Option.Some(algBytes, nextOffset) ->
            let algorithmName = System.Text.Encoding.ASCII.GetString(algBytes)
            let remainder = blob.[nextOffset..]
            Option.Some(algorithmName, remainder)

    /// Verify a signature only when its algorithm matches the negotiated or requested algorithm.
    let verifyPublicKeySignature (expectedAlgorithm: string) (publicKeyBlob: byte[]) (signatureBlob: byte[]) (data: byte[]) =
        match parsePublicKeyBlob publicKeyBlob, parsePublicKeyBlob signatureBlob with
        | Option.Some(keyAlg, keyData), Option.Some(sigAlg, sigData)
            when sigAlg = expectedAlgorithm &&
                 ((keyAlg = "ssh-ed25519" && sigAlg = "ssh-ed25519") ||
                  (keyAlg = "ssh-rsa" && (sigAlg = "rsa-sha2-256" || sigAlg = "rsa-sha2-512"))) ->
            // Extract actual signature from sigData (length-prefixed, no trailing bytes)
            match tryReadLengthPrefixed sigData 0 with
            | Option.Some(signature, sigNext) when sigNext = sigData.Length ->
                match keyAlg with
                | "ssh-ed25519" ->
                    // keyData is: uint32 length || raw_public_key (exactly 32 bytes, no trailing bytes)
                    match tryReadLengthPrefixed keyData 0 with
                    | Option.Some(rawKey, keyNext) when keyNext = keyData.Length && rawKey.Length = 32 && signature.Length = 64 ->
                        try
                            verifyEd25519 rawKey data signature
                        with _ -> false
                    | _ -> false
                | "ssh-rsa" ->
                    // Parse RSA public key: canonical positive mpint e || mpint n, no trailing bytes
                    try
                        match tryReadPositiveMpint keyData 0 with
                        | Option.None -> false
                        | Option.Some(exponent, nextOffset) ->
                            match tryReadPositiveMpint keyData nextOffset with
                            | Option.Some(modulus, endOffset) when endOffset = keyData.Length ->
                                use rsa = RSA.Create()
                                let parameters = RSAParameters(
                                    Exponent = exponent,
                                    Modulus = modulus
                                )
                                rsa.ImportParameters(parameters)

                                match sigAlg with
                                | "rsa-sha2-512" ->
                                    rsa.VerifyData(data, signature, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)
                                | "rsa-sha2-256" ->
                                    rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                                | _ -> false
                            | _ -> false
                    with _ -> false
                | _ -> false
            | _ -> false
        | _ -> false
#endif
