# Code Guidelines

- As a general rule, follow the recommendations of the C++ Core Guidelines.
- Always brace conditional and loop bodies, even a single statement (MISRA C++ Rule 9.3.1).
- Always declare an explicit underlying type on enumerations (MISRA C++ Rule 10.2.1).
- Mark single-argument constructors and conversion operators as explicit (MISRA C++ Rule 15.1.3).
- Initialize variables at declaration (MISRA C++ Rule 11.6.1).
- For the rest, in C++ use a style similar to the CPP core guidelines

# Code style 
- Use '//' comment style and '///' for documentations
- Use `pragma once` instead of include guards
- Respect the existing namespace hierarchy
- Avoid the usage of `using namespace` in C++
- Type need to be written in CamelCase
- functions and variable names are in snakecase
- do not use pre-increment and post-increment syntax outside of for loops
- Use fixed-size integer types everywhere (`std::int32_t`, `std::uint64_t`, ...). Platform-dependent
  integer types (`int`, `long`, `unsigned`, `short`, `std::size_t`, ...) are only allowed at C API call
  boundaries (syscalls, POSIX functions, kernel structs, `main`'s signature), with an explicit cast



# Code best practice
- Avoid multiple bool in struct
 -  Use std::bitset associated constexpr alias/flag for the bit positionning
- Avoid the usage of raw pointers for array and C style array
 - Use std::array for static array
 - Use std::span for read only access over an array
 - Use std::string_view for view
 - Use std::vector for basic resizable storage
 - Use mdspan or xtensor for multi dimensional tensors
- Avoid returning or passing pointers to functions
 - Use reference when you can
 - Use optional<> for nullable
- Avoid to use exception
 - Exception should be used mainly for assertion and logic error
 - Use tl::expected for result and error management. Follow the Result<value,Error> style of Rust
- Avoid the usage of <iostream> and <fstream>
 - Prefer the usage of libfmt or std::format for formatting
 - Prefer dojio ( https://github.com/radiostreams/dojio ) if you can use asynchronous I/O


# Memory allocation
 - Do not use std::vector and std::string or any other type that do dynamic memory allocation in the critical path (e.g server/client sendingreceiving loop)
  - If you do need string or a vector, prefer to use std::pmr::{string,vector} and associate them with a memory pool
  - Always reserve() memory wit an heuristic of the usage necessary and an upper bound.
 - Always try to get a hierachy of memory resources(pools) with the last resource in the chain bein the global allocator
  - If your dynamic allocation are scoped, try to leverage `monotonic_buffer_resource` as a pool
  - If your allocation are living only on a thread and never leaving it, try to leverage `unsynchronized_pool_resource`
  - Size your pool to an allocation size that will cover 99% of the usage
 - For anything that does memory or pool allocation, you SHOULD always have an upper bound value to mitigate the risk of DDOS attack based on resource exhaustion


