// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import CryptoKit
let f = try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[1])).object()
let now = f["now"] as! Int64
let o = try Offer(f.text("qr"),now:now)
let client = try Client(pin:o.pin,
    signing:P256.Signing.PrivateKey(derRepresentation:Data(url64:f.text("sign"))),
    encryption:P256.KeyAgreement.PrivateKey(derRepresentation:Data(url64:f.text("box"))))
let id = try f.text("id")
try require(o.proof(client.sign,client.box,id) == f.text("proof"))
let raw = try f.text("request")
let task = try client.open(raw,now:now)
try require(task.text == "Enter the test code" && task.id == id)
try require((try? client.open(raw,now:now+60001)) == nil)
try require((try? client.open(raw+"x",now:now)) == nil)
let response = try client.answer(task,value:"fixture answer",now:now)
try response.write(toFile:CommandLine.arguments[2],atomically:true,encoding:.utf8)
