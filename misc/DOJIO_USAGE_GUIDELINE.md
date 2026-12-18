
# Dojio

## Best practices for Dojio usage


### Rule #1: Do *NOT* pass reference captures in the lambda associated with Dojio callbacks. Including 'this'

*Reason*: Asynchronous programming is notoriously tricky and it is extremly easy to create footguns with use-after-free and dangling references in callbacks.

*Solution*:
- Dojio is constructed around the idea of value semantics
- Do not even pass 'this' in the capture of a lambda, pass data element individually.
- You should be able to do everything you want with Dojio using only Move and Copy semantics
- If you need to pass complex value using Move semantics: 
  - Use the template `BoxPtr`

*Consequences if not respected*: You *will* shoot yourself in the foot and encounter memory issues

### Rule #2: Do not use std::shared_ptr to share value between callback

*Resons*: std::shared_ptr uses internally atomic inc/dec. This implies a performance penatly which is not required with Dojio

*Solution*: use `SharedValue`. It is a lighter and faster alternative.

*Consequences if not respected*: Performance penalty and useless allocations


### Rule #3: Do not use `Engines` methods from other thread than the processing one


*Reason*: Engine APIs, including submit are not thread safe and you will crash or trigger race conditions

*Solution*: 
- Use `Channel` for communicating between `Engine` with values inside or `std::variant` of values

*Consequences if not respected*: Crash, memory corruptions, deadlock

### Rule #4: Avoid std::function if you can

*Reason*: std::function has a performance cost and can imply memory allocation. Try to avoid it when you can pass directly a typed lambda.

*Solution*: Pass your lambda directly to submit. If you have mutual dependencies betweem the lambda, use free functions with forward declarations.

*Consequences if not respected*: Reduced performance, excessive memory allocation and poor readability.

## Rule #5: If you are using Dojio async: use continuation passing style (CSP), not blocking calls 

*Reason*: Do not block or wait for return within the RingEngine event loop. If you do, you will block the loop and destory performance

*Solution*: CSP is a style where you do chain your actions are chained by continuation (callback). That contrast with *classic* style where every funtion *return* values.

*Consequences if not respected*: Reduced performance and potentially deadlock.
