import Darwin
import Foundation

enum Footprint {
    static func generation() -> [String: Any] {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let observed = proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, size)
        return [
            "pid": getpid(),
            "processStartSeconds": observed == size ? info.pbi_start_tvsec as Any : NSNull(),
            "processStartMicroseconds": observed == size ? info.pbi_start_tvusec as Any : NSNull(),
        ]
    }

    static func cpuUsage() -> [String: Any] {
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { return [:] }
        func micros(_ value: timeval) -> Int64 {
            Int64(value.tv_sec) * 1_000_000 + Int64(value.tv_usec)
        }
        return [
            "userCPUMicros": micros(usage.ru_utime),
            "systemCPUMicros": micros(usage.ru_stime),
            "maxRSSBytes": usage.ru_maxrss,
        ]
    }

    static func snapshot(final: Bool = false, coverage: [String] = []) -> [String: Any] {
        var info = task_vm_info_data_t()
        let word = MemoryLayout<natural_t>.size
        let capacity = MemoryLayout<task_vm_info_data_t>.size / word
        var count = mach_msg_type_number_t(capacity)
        let status = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        let current = MemoryLayout<task_vm_info_data_t>.offset(of: \.phys_footprint)
        let peak = MemoryLayout<task_vm_info_data_t>.offset(of: \.ledger_phys_footprint_peak)
        let currentAvailable = status == KERN_SUCCESS && current.map {
            Int(count) * word >= $0 + MemoryLayout<mach_vm_size_t>.size
        } == true
        let peakAvailable = status == KERN_SUCCESS && peak.map {
            Int(count) * word >= $0 + MemoryLayout<Int64>.size
        } == true && info.ledger_phys_footprint_peak > 0
        return [
            "schemaVersion": 1,
            "metric": "physical_footprint",
            "unit": "bytes",
            "scope": "network-extension-process",
            "processID": getpid(),
            "observedMonotonicNanoseconds": DispatchTime.now().uptimeNanoseconds,
            "currentBytes": currentAvailable ? info.phys_footprint as Any : NSNull(),
            "lifetimePeakBytes": peakAvailable ? UInt64(info.ledger_phys_footprint_peak) as Any : NSNull(),
            "residentBytes": currentAvailable ? info.resident_size as Any : NSNull(),
            "returnedWords": count,
            "machStatus": status,
            "available": currentAvailable && peakAvailable,
            "currentAvailable": currentAvailable,
            "peakAvailable": peakAvailable,
            "finalObservation": final,
            "observationPoint": final ? "after-core-stop-destroy-and-observer-join" : "live",
            "coverage": coverage,
        ]
    }
}
