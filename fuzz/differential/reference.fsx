// The differential leg's reference half: the .NET reference's verdict on every input, under each
// claim, in the format the Rust half's `differential verdicts` writes.
//
// It loads the reference's BUILT assemblies (its test project's output, which carries the toy
// witness) and composes the profile reader exactly as the reference's own profile-scoped leg does:
// ProgramWire.parseDocument, then the profiles, then the family round trip, and under
// canonical-bytes the family's bytes held to the bytes received. differential.ps1 substitutes the
// build directory for the placeholder below and runs it with `dotnet fsi`.
//
// usage (through differential.ps1): dotnet fsi reference.fsx <inputs-file> <verdicts-file>

#r "__REFERENCE_BIN__/Fuaran.Core.Text.dll"
#r "__REFERENCE_BIN__/Fuaran.Core.Tree.dll"
#r "__REFERENCE_BIN__/Fuaran.Core.Unit.dll"
#r "__REFERENCE_BIN__/Fuaran.Core.Wire.dll"
#r "__REFERENCE_BIN__/Fuaran.Core.OpStream.dll"
#r "__REFERENCE_BIN__/Fuaran.Core.Column.dll"
#r "__REFERENCE_BIN__/Fuaran.Program.Runtime.dll"
#r "__REFERENCE_BIN__/Fuaran.Program.dll"
#r "__REFERENCE_BIN__/Fuaran.Program.Bounded.dll"
#r "__REFERENCE_BIN__/Fuaran.Program.Server.dll"
#r "__REFERENCE_BIN__/Fuaran.Program.Tests.dll"

open System
open System.IO
open System.Text
open System.Security.Cryptography
open Fuaran.Core
open Fuaran.Program.Bounded
open Fuaran.Program.Server
open Fuaran.Program.Tests
open Fuaran.Program.Tests.ToyDomain

// The reference's own composition (ToyWireConformanceTests.wireWitness), restated.
let wireWitness: FullWitness<ToyNode, ToyAction, ToyExpr, ToyStore, ToyOp, ToyEffect> =
    let toy = ToyDomain.witness

    { toy with
        State =
            { toy.State with
                Stream =
                    { toy.State.Stream with
                        Encode = fun op -> Canonical.write Rendering.CrossHost (ToyWire.encodeOp op)
                        Decode = ToyWire.parseWith ToyWire.decodeOp } }
        Dispatch =
            { toy.Dispatch with
                Action =
                    { toy.Dispatch.Action with
                        Encode = ToyWire.encodeAction
                        Decode = ToyWire.decodeAction }
                Effect =
                    { toy.Dispatch.Effect with
                        Encode = ToyWire.encodeEffect
                        Decode = fun value -> ToyWire.decodeEffect (Canonical.write Rendering.Declared value) } } }

let roundTrip (document: string) (bytes: string) =
    match document with
    | "client-effect" ->
        ProgramWire.parseDocument bytes
        |> Result.bind (ProgramWire.decodeClientEffect wireWitness)
        |> Result.map (ProgramWire.encodeClientEffect wireWitness)
    | _ ->
        ProgramWire.parseDocument bytes
        |> Result.bind (fun value ->
            match document with
            | "handler" ->
                HandlerWire.decodeHandlerJson wireWitness value
                |> Result.bind (HandlerWire.encodeHandlerJson wireWitness)
            | "server-effect" ->
                HandlerWire.decodeEffect wireWitness value
                |> Result.bind (HandlerWire.encodeEffect wireWitness)
            | "outcome" ->
                HandlerWire.decodeReportJson wireWitness value
                |> Result.bind (HandlerWire.encodeReportJson wireWitness)
            | "invocation" -> ProgramWire.decodeInvocation value |> Result.map ProgramWire.encodeInvocation
            | "logic-tree-ref" ->
                ProgramWire.decodeLogicTreeRef value
                |> Result.map ProgramWire.encodeLogicTreeRef
            | other -> failwithf "unknown document kind %s" other)
        |> Result.map ProgramWire.render

// The reference leg's profile reader (ToyWireConformanceTests.fs), restated.
let hasNonIntegerNumber (text: string) : bool =
    let isNumberChar (c: char) =
        Char.IsAsciiDigit c || c = '-' || c = '+' || c = '.' || c = 'e' || c = 'E'

    let mutable i = 0
    let mutable found = false

    while not found && i < text.Length do
        let c = text[i]

        if c = '"' then
            i <- i + 1

            while i < text.Length && text[i] <> '"' do
                i <- i + (if text[i] = '\\' then 2 else 1)

            i <- i + 1
        elif c = '-' || Char.IsAsciiDigit c then
            while i < text.Length && isNumberChar text[i] do
                if text[i] = '.' || text[i] = 'e' || text[i] = 'E' then
                    found <- true

                i <- i + 1
        else
            i <- i + 1

    found

let canonicalOf (document: string) (value: JVal) : string =
    if document = "client-effect" then
        Canonical.write Rendering.Declared value
    else
        ProgramWire.render value

let profileRead (canonicalBytes: bool) (integerOnly: bool) (document: string) (bytes: string) =
    let nonCanonical () =
        ProgramWire.refuse "non-canonical-bytes" "the bytes are not the canonical encoding"

    match ProgramWire.parseDocument bytes with
    | Error refusal -> Error refusal
    | Ok value ->
        if integerOnly && hasNonIntegerNumber bytes then
            ProgramWire.refuse "non-integer-number" "a number token carries a fraction or an exponent"
        elif canonicalBytes && canonicalOf document value <> bytes then
            nonCanonical ()
        else
            match roundTrip document bytes with
            | Ok emitted when canonicalBytes && emitted <> bytes -> nonCanonical ()
            | other -> other

let claims = [ (false, false); (true, false); (false, true); (true, true) ]
let strict = UTF8Encoding(false, true)

let fromHex (h: string) = Convert.FromHexString h

let sha (s: string) =
    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes s)).ToLowerInvariant()

let args = fsi.CommandLineArgs |> Array.skip 1
let lines = File.ReadAllLines args[0]
let out = StringBuilder()

for line in lines do
    let parts = line.Split '\t'
    let kind, hex = parts[0], parts[1]
    out.Append(kind).Append('\t').Append(hex) |> ignore

    let text =
        try
            Some(strict.GetString(fromHex hex))
        with _ ->
            None

    for (cb, io) in claims do
        let v =
            match text with
            | None -> "reject:malformed-json"
            | Some t ->
                try
                    match profileRead cb io kind t with
                    | Ok emitted -> "ok:" + sha emitted
                    | Error refusal -> "reject:" + refusal.Class
                with ex ->
                    "throw:" + ex.GetType().Name

        out.Append('\t').Append(v) |> ignore

    out.Append('\n') |> ignore

File.WriteAllText(args[1], out.ToString())
printfn "%d verdicts" lines.Length
