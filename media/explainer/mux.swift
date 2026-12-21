/* Joins the video track of one file and the audio track of another without re-encoding.
   usage: mux VIDEO.mp4 AUDIO.m4a OUT.mp4 */
import AVFoundation

let args = CommandLine.arguments
guard args.count == 4 else { fatalError("usage: mux VIDEO.mp4 AUDIO.m4a OUT.mp4") }
let out = URL(fileURLWithPath: args[3])
let video = AVURLAsset(url: URL(fileURLWithPath: args[1])), audio = AVURLAsset(url: URL(fileURLWithPath: args[2]))
let length = try await video.load(.duration)
let film = AVMutableComposition()
for (asset, kind) in [(video, AVMediaType.video), (audio, AVMediaType.audio)] {
    let source = try await asset.loadTracks(withMediaType: kind)[0]
    let span = CMTimeRange(start: .zero, duration: min(length, try await asset.load(.duration)))
    let track = film.addMutableTrack(withMediaType: kind, preferredTrackID: kCMPersistentTrackID_Invalid)!
    try track.insertTimeRange(span, of: source, at: .zero)
}
try? FileManager.default.removeItem(at: out)
let export = AVAssetExportSession(asset: film, presetName: AVAssetExportPresetPassthrough)!
export.shouldOptimizeForNetworkUse = true
export.metadata = []
try await export.export(to: out, as: .mp4)
print("\(CMTimeGetSeconds(length)) s written")
