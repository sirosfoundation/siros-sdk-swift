// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosTransport

#if canImport(EngineAdapterSdk)
import EngineAdapterSdk

/// The LOCAL engine's streaming HTTP port. Response bytes are bounded before
/// every append, declared oversized bodies are refused, and redirect following
/// is limited to the original origin even when the engine permits redirects.
final class URLSessionEngineHttp: HttpClient, @unchecked Sendable {
    func send(request: HttpRequest) async throws -> HttpResponse {
        guard let url = URL(string: request.url), request.maxResponseBytes <= UInt64(Int.max) else {
            throw EngineAdapterSdk.SdkError.Transport("the engine's fetch request is invalid")
        }
        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body
        for header in request.headers {
            urlRequest.setValue(header.value, forHTTPHeaderField: header.name)
        }

        let timeout = min(max(request.timeoutMs, 1), 60_000)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = Double(timeout) / 1000
        configuration.timeoutIntervalForResource = Double(timeout) / 1000
        let delegate = EngineHttpDelegate(
            maxBytes: Int(request.maxResponseBytes),
            followRedirects: request.redirects != RedirectPolicy.none
        )
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        let timer = Task {
            try? await Task.sleep(nanoseconds: timeout * 1_000_000)
            delegate.cancel()
        }
        defer {
            timer.cancel()
            session.invalidateAndCancel()
        }
        do {
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    delegate.start(session.dataTask(with: urlRequest), continuation: continuation)
                }
            } onCancel: {
                delegate.cancel()
            }
        } catch EngineHttpError.tooLarge {
            throw EngineAdapterSdk.SdkError.Transport("response exceeded the engine's declared limit")
        } catch EngineHttpError.cancelled {
            throw EngineAdapterSdk.SdkError.Transport("the engine's HTTP request was cancelled")
        }
    }
}

private enum EngineHttpError: Error {
    case tooLarge
    case invalidResponse
    case cancelled
}

private final class EngineHttpDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maxBytes: Int
    private let followRedirects: Bool
    private let lock = NSLock()
    private var buffer = Data()
    private var status: Int?
    private var continuation: CheckedContinuation<HttpResponse, Error>?
    private var task: URLSessionDataTask?
    private var finished = false

    init(maxBytes: Int, followRedirects: Bool) {
        self.maxBytes = maxBytes
        self.followRedirects = followRedirects
    }

    func start(_ task: URLSessionDataTask, continuation: CheckedContinuation<HttpResponse, Error>) {
        lock.lock()
        if finished {
            lock.unlock()
            continuation.resume(throwing: EngineHttpError.cancelled)
            return
        }
        self.task = task
        self.continuation = continuation
        lock.unlock()
        task.resume()
    }

    func cancel() {
        lock.lock()
        let task = self.task
        lock.unlock()
        task?.cancel()
        finish(.failure(EngineHttpError.cancelled))
    }

    private func finish(_ result: Result<HttpResponse, Error>) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }

    private func fail(_ task: URLSessionTask, _ error: Error) {
        task.cancel()
        finish(.failure(error))
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse else {
            completionHandler(.cancel)
            fail(dataTask, EngineHttpError.invalidResponse)
            return
        }
        guard response.expectedContentLength <= Int64(maxBytes) else {
            completionHandler(.cancel)
            fail(dataTask, EngineHttpError.tooLarge)
            return
        }
        lock.lock()
        status = http.statusCode
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let tooBig = buffer.count + data.count > maxBytes
        if !tooBig { buffer.append(data) }
        lock.unlock()
        if tooBig { fail(dataTask, EngineHttpError.tooLarge) }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard followRedirects, let original = task.originalRequest?.url, let target = request.url,
              original.scheme?.lowercased() == target.scheme?.lowercased(),
              original.host == target.host, original.port == target.port else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            finish(.failure(error))
            return
        }
        lock.lock()
        let status = self.status
        let body = buffer
        lock.unlock()
        guard let status else {
            finish(.failure(EngineHttpError.invalidResponse))
            return
        }
        if !(200..<300).contains(status), !body.isEmpty {
            // The verifier/issuer's refusal reason is otherwise invisible to
            // the engine's caller (the on-device GDC finding).
            print("Local engine HTTP \(status): \(String(decoding: body, as: UTF8.self))")
        }
        finish(.success(HttpResponse(status: UInt16(status), body: body)))
    }
}
#endif
