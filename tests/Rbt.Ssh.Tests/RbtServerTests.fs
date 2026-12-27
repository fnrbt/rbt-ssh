module Rbt.Ssh.Tests.RbtServerTests

open System
open System.Diagnostics
open System.IO
open System.Net
open System.Net.Sockets
open System.Text
open System.Threading
open Xunit
open Rbt.Ssh

let private networkTransport (client: TcpClient) : RbtSshTransport =
    let stream = client.GetStream()
    {
        Read = fun buf off count ->
            try stream.Read(buf, off, count)
            with _ -> 0
        Write = fun buf off count ->
            try
                stream.Write(buf, off, count)
                stream.Flush()
                count
            with _ -> -1
        Close = fun () ->
            try stream.Dispose() with _ -> ()
            try client.Dispose() with _ -> ()
    }

let private startOneShot (cfg: RbtServerConfig) (cbs: RbtServerCallbacks) =
    let listener = new TcpListener(IPAddress.Loopback, 0)
    listener.Start()
    let port = (listener.LocalEndpoint :?> IPEndPoint).Port
    let mutable outcome : Result<string, string> option = None
    let doneEvt = new ManualResetEventSlim(false)
    let thread =
        Thread(fun () ->
            try
                try
                    use client = listener.AcceptTcpClient()
                    outcome <- Some (RbtServer.runSession (networkTransport client) cfg cbs)
                with ex ->
                    outcome <- Some (Error ex.Message)
            finally
                listener.Stop()
                doneEvt.Set())
    thread.IsBackground <- true
    thread.Start()
    (port, doneEvt, fun () -> outcome)

let private makeConfig (pw: string option) (authKeyBlob: byte[] option) =
    let (pubBlob, privKey) = RbtServer.generateEd25519HostKeyPair ()
    let fp = RbtServer.formatFingerprintSha256 pubBlob
    let cfg = {
        ServerVersion = RbtServer.DefaultServerVersion
        HostKeyPublicBlob = pubBlob
        HostKeyEd25519PrivateKey = privKey
        Username = "root"
        Password = pw
        AuthorizedKeyBlob = authKeyBlob
        MaxAuthAttempts = 4
        Banner = "dinah banner\n"
        Prompt = "dinah# "
    }
    (cfg, fp)

let private echoCallbacks : RbtServerCallbacks =
    {
        EvalLine = fun line ->
            let t = line.Trim()
            if t = "exit" || t = "quit" then ("bye\n", true)
            elif t = "ping" then ("pong\n", false)
            else ("echo:" + t + "\n", false)
        EvalExec = fun cmd ->
            if cmd.Trim() = "fail" then ("err\n", 7)
            else ("ok:" + cmd.Trim() + "\n", 0)
    }

[<Fact>]
let ``parseAuthorizedEd25519Key accepts valid key and rejects junk`` () =
    let (pubBlob, _) = RbtServer.generateEd25519HostKeyPair ()
    let line = "ssh-ed25519 " + Convert.ToBase64String(pubBlob) + " root@test"
    match RbtServer.parseAuthorizedEd25519Key line with
    | None -> failwith "expected valid key"
    | Some decoded ->
        Assert.Equal<byte>(pubBlob, decoded)
    Assert.True((RbtServer.parseAuthorizedEd25519Key "ssh-rsa AAAA comment").IsNone)
    Assert.True((RbtServer.parseAuthorizedEd25519Key "ssh-ed25519 !!!notb64!!!").IsNone)
    Assert.True((RbtServer.parseAuthorizedEd25519Key "").IsNone)

[<Fact>]
let ``formatFingerprintSha256 matches PrivateKeyFile fingerprint`` () =
    let (pubBlob, _) = RbtServer.generateEd25519HostKeyPair ()
    Assert.Equal(PrivateKeyFile.fingerprint pubBlob, RbtServer.formatFingerprintSha256 pubBlob)

[<Fact>]
let ``RbtServer handles password auth and exec with Rbt.Ssh.Client`` () =
    let (cfg, fp) = makeConfig (Some "rbt-os") None
    let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks
    let clientCfg = { ClientConfig.defaults with Username = "root"; HostKeyVerification = Fingerprint [ fp ] }
    match Client.connectAsync "127.0.0.1" port clientCfg { Username = "root"; Methods = [ ClientAuth.PasswordAuth "rbt-os" ] } |> Async.RunSynchronously with
    | Error e -> failwith $"connect failed: {e}"
    | Ok client ->
        try
            match Client.exec client "sys.uptime()" |> Async.RunSynchronously with
            | Error e -> failwith $"exec failed: {e}"
            | Ok (code, stdout, _) ->
                Assert.Equal(0u, code)
                Assert.Equal("ok:sys.uptime()\n", Encoding.UTF8.GetString stdout)
            match Client.exec client "fail" |> Async.RunSynchronously with
            | Error e -> failwith $"second exec failed: {e}"
            | Ok (code, stdout, _) ->
                Assert.Equal(7u, code)
                Assert.Equal("err\n", Encoding.UTF8.GetString stdout)
        finally
            Client.disconnect client |> Async.RunSynchronously
    Assert.True(doneEvt.Wait(5000))
    match getOutcome () with
    | Some (Ok user) -> Assert.Equal("root", user)
    | other -> failwith $"unexpected server outcome: {other}"

[<Fact>]
let ``RbtServer handles ed25519 publickey probe and signed auth with Rbt.Ssh.Client`` () =
    let (userPubBlob, userPriv) = RbtServer.generateEd25519HostKeyPair ()
    let (cfg, fp) = makeConfig None (Some userPubBlob)
    let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks
    let userKey : HostKey = {
        KeyType = HostKeyType.Ed25519
        PublicKeyBlob = userPubBlob
        PrivateKey = (Array.empty<byte>, userPriv) :> obj
    }
    let clientCfg = { ClientConfig.defaults with Username = "root"; HostKeyVerification = Fingerprint [ fp ] }
    match Client.connectAsync "127.0.0.1" port clientCfg { Username = "root"; Methods = [ ClientAuth.PublicKeyAuth userKey ] } |> Async.RunSynchronously with
    | Error e -> failwith $"connect failed: {e}"
    | Ok client ->
        try
            match Client.exec client "let x = 2 + 2; x" |> Async.RunSynchronously with
            | Error e -> failwith $"exec failed: {e}"
            | Ok (code, stdout, _) ->
                Assert.Equal(0u, code)
                Assert.Equal("ok:let x = 2 + 2; x\n", Encoding.UTF8.GetString stdout)
        finally
            Client.disconnect client |> Async.RunSynchronously
    Assert.True(doneEvt.Wait(5000))
    match getOutcome () with
    | Some (Ok user) -> Assert.Equal("root", user)
    | other -> failwith $"unexpected server outcome: {other}"

[<Fact>]
let ``RbtServer rejects wrong password`` () =
    let (cfg, fp) = makeConfig (Some "rbt-os") None
    let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks
    let clientCfg = { ClientConfig.defaults with Username = "root"; HostKeyVerification = Fingerprint [ fp ] }
    match Client.connectAsync "127.0.0.1" port clientCfg { Username = "root"; Methods = [ ClientAuth.PasswordAuth "wrong" ] } |> Async.RunSynchronously with
    | Ok client ->
        Client.disconnect client |> Async.RunSynchronously
        failwith "expected authentication failure"
    | Error (AuthenticationError _) -> ()
    | Error e -> failwith $"unexpected error: {e}"
    Assert.True(doneEvt.Wait(5000))
    match getOutcome () with
    | Some (Error _) -> ()
    | other -> failwith $"expected server error outcome, got: {other}"

[<Fact>]
let ``RbtServer handles wrong public key gracefully`` () =
    let (authorizedPub, _) = RbtServer.generateEd25519HostKeyPair ()
    let (otherPub, otherPriv) = RbtServer.generateEd25519HostKeyPair ()
    let (cfg, fp) = makeConfig None (Some authorizedPub)
    let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks
    let badKey : HostKey = {
        KeyType = HostKeyType.Ed25519
        PublicKeyBlob = otherPub
        PrivateKey = (Array.empty<byte>, otherPriv) :> obj
    }
    let clientCfg = { ClientConfig.defaults with Username = "root"; HostKeyVerification = Fingerprint [ fp ] }
    match Client.connectAsync "127.0.0.1" port clientCfg { Username = "root"; Methods = [ ClientAuth.PublicKeyAuth badKey ] } |> Async.RunSynchronously with
    | Ok client ->
        Client.disconnect client |> Async.RunSynchronously
        failwith "expected authentication failure"
    | Error (AuthenticationError _) -> ()
    | Error e -> failwith $"unexpected error: {e}"
    Assert.True(doneEvt.Wait(5000))
    match getOutcome () with
    | Some (Error _) -> ()
    | other -> failwith $"expected server error outcome, got: {other}"

[<Fact>]
let ``RbtServer interoperates with OpenSSH ssh client via ed25519 key`` () =
    if File.Exists("/usr/bin/ssh") && File.Exists("/usr/bin/ssh-keygen") then
        let tmp = Path.Combine(Path.GetTempPath(), "rbt-sshd-test-" + Guid.NewGuid().ToString("N"))
        Directory.CreateDirectory(tmp) |> ignore
        try
            let keyPath = Path.Combine(tmp, "id_ed25519")
            let kg = ProcessStartInfo("/usr/bin/ssh-keygen")
            kg.ArgumentList.Add("-t"); kg.ArgumentList.Add("ed25519")
            kg.ArgumentList.Add("-N"); kg.ArgumentList.Add("")
            kg.ArgumentList.Add("-f"); kg.ArgumentList.Add(keyPath)
            kg.RedirectStandardOutput <- true
            kg.RedirectStandardError <- true
            use pKg = Process.Start(kg)
            Assert.True(pKg.WaitForExit(10000))
            Assert.Equal(0, pKg.ExitCode)

            let pubLine = File.ReadAllText(keyPath + ".pub")
            let authBlob =
                match RbtServer.parseAuthorizedEd25519Key pubLine with
                | Some b -> b
                | None -> failwith "failed to parse ssh-keygen ed25519 pubkey"

            let (cfg, _) = makeConfig None (Some authBlob)
            let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks

            let ssh = ProcessStartInfo("/usr/bin/ssh")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("StrictHostKeyChecking=no")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("UserKnownHostsFile=/dev/null")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("IdentitiesOnly=yes")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("BatchMode=yes")
            ssh.ArgumentList.Add("-i"); ssh.ArgumentList.Add(keyPath)
            ssh.ArgumentList.Add("-p"); ssh.ArgumentList.Add(string port)
            ssh.ArgumentList.Add("root@127.0.0.1")
            ssh.ArgumentList.Add("disks.list()")
            ssh.RedirectStandardOutput <- true
            ssh.RedirectStandardError <- true
            use pSsh = Process.Start(ssh)
            let stdout = pSsh.StandardOutput.ReadToEnd()
            let stderr = pSsh.StandardError.ReadToEnd()
            Assert.True(pSsh.WaitForExit(10000), $"ssh timed out: {stderr}")
            Assert.True(pSsh.ExitCode = 0, $"ssh exit {pSsh.ExitCode}: {stderr}")
            Assert.Equal("ok:disks.list()\n", stdout)
            Assert.True(doneEvt.Wait(5000))
            match getOutcome () with
            | Some (Ok "root") -> ()
            | other -> failwith $"unexpected server outcome: {other}"
        finally
            try Directory.Delete(tmp, true) with _ -> ()

[<Fact>]
let ``RbtServer interoperates with OpenSSH ssh client via password auth`` () =
    if File.Exists("/usr/bin/ssh") then
        let tmp = Path.Combine(Path.GetTempPath(), "rbt-sshd-pw-" + Guid.NewGuid().ToString("N"))
        Directory.CreateDirectory(tmp) |> ignore
        try
            let askpass = Path.Combine(tmp, "askpass.sh")
            File.WriteAllText(askpass, "#!/bin/sh\nprintf 'rbt-os\\n'\n")
            let chmod = ProcessStartInfo("/bin/chmod")
            chmod.ArgumentList.Add("+x"); chmod.ArgumentList.Add(askpass)
            use pCh = Process.Start(chmod)
            Assert.True(pCh.WaitForExit(5000))

            let (cfg, _) = makeConfig (Some "rbt-os") None
            let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks

            let ssh = ProcessStartInfo("/usr/bin/ssh")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("StrictHostKeyChecking=no")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("UserKnownHostsFile=/dev/null")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("PubkeyAuthentication=no")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("PreferredAuthentications=password")
            ssh.ArgumentList.Add("-p"); ssh.ArgumentList.Add(string port)
            ssh.ArgumentList.Add("root@127.0.0.1")
            ssh.ArgumentList.Add("sys.mem()")
            ssh.Environment.["SSH_ASKPASS"] <- askpass
            ssh.Environment.["SSH_ASKPASS_REQUIRE"] <- "force"
            ssh.Environment.["DISPLAY"] <- ":0"
            ssh.RedirectStandardOutput <- true
            ssh.RedirectStandardError <- true
            use pSsh = Process.Start(ssh)
            let stdout = pSsh.StandardOutput.ReadToEnd()
            let stderr = pSsh.StandardError.ReadToEnd()
            Assert.True(pSsh.WaitForExit(10000), $"ssh timed out: {stderr}")
            Assert.True(pSsh.ExitCode = 0, $"ssh exit {pSsh.ExitCode}: {stderr}")
            Assert.Equal("ok:sys.mem()\n", stdout)
            Assert.True(doneEvt.Wait(5000))
            match getOutcome () with
            | Some (Ok "root") -> ()
            | other -> failwith $"unexpected server outcome: {other}"
        finally
            try Directory.Delete(tmp, true) with _ -> ()

[<Fact>]
let ``RbtServer interactive shell supports line editing, echo, backspace, Ctrl-C, and exit`` () =
    if File.Exists("/usr/bin/ssh") && File.Exists("/usr/bin/ssh-keygen") then
        let tmp = Path.Combine(Path.GetTempPath(), "rbt-sshd-sh-" + Guid.NewGuid().ToString("N"))
        Directory.CreateDirectory(tmp) |> ignore
        try
            let keyPath = Path.Combine(tmp, "id_ed25519")
            let kg = ProcessStartInfo("/usr/bin/ssh-keygen")
            kg.ArgumentList.Add("-t"); kg.ArgumentList.Add("ed25519")
            kg.ArgumentList.Add("-N"); kg.ArgumentList.Add("")
            kg.ArgumentList.Add("-f"); kg.ArgumentList.Add(keyPath)
            kg.RedirectStandardOutput <- true
            kg.RedirectStandardError <- true
            use pKg = Process.Start(kg)
            Assert.True(pKg.WaitForExit(10000))
            Assert.Equal(0, pKg.ExitCode)

            let authBlob = (RbtServer.parseAuthorizedEd25519Key (File.ReadAllText(keyPath + ".pub"))).Value
            let (cfg, _) = makeConfig None (Some authBlob)
            let (port, doneEvt, getOutcome) = startOneShot cfg echoCallbacks

            let ssh = ProcessStartInfo("/usr/bin/ssh")
            ssh.ArgumentList.Add("-T")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("StrictHostKeyChecking=no")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("UserKnownHostsFile=/dev/null")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("IdentitiesOnly=yes")
            ssh.ArgumentList.Add("-o"); ssh.ArgumentList.Add("BatchMode=yes")
            ssh.ArgumentList.Add("-i"); ssh.ArgumentList.Add(keyPath)
            ssh.ArgumentList.Add("-p"); ssh.ArgumentList.Add(string port)
            ssh.ArgumentList.Add("root@127.0.0.1")
            ssh.RedirectStandardInput <- true
            ssh.RedirectStandardOutput <- true
            ssh.RedirectStandardError <- true
            use pSsh = Process.Start(ssh)
            // Send: "pix\x7fng\r" (backspace fixes to "ping"), "bad\x03" (Ctrl-C cancels), "exit\r"
            let script = Encoding.ASCII.GetBytes("pix\x7fng\rbad\x03exit\r")
            pSsh.StandardInput.BaseStream.Write(script, 0, script.Length)
            pSsh.StandardInput.BaseStream.Flush()
            pSsh.StandardInput.Close()
            let stdout = pSsh.StandardOutput.ReadToEnd()
            let stderr = pSsh.StandardError.ReadToEnd()
            Assert.True(pSsh.WaitForExit(10000), $"ssh timed out: {stderr}")
            Assert.True(pSsh.ExitCode = 0, $"ssh exit {pSsh.ExitCode}: {stderr}")
            Assert.Contains("dinah banner", stdout)
            Assert.Contains("dinah# ", stdout)
            Assert.Contains("pong", stdout)
            Assert.Contains("^C", stdout)
            Assert.Contains("bye", stdout)
            Assert.True(doneEvt.Wait(5000))
            match getOutcome () with
            | Some (Ok "root") -> ()
            | other -> failwith $"unexpected server outcome: {other}"
        finally
            try Directory.Delete(tmp, true) with _ -> ()
