// False error, not a hole. A class with a pimpl links only if every file sees the State complete or
// every file sees it incomplete: the "defined differently" hash follows the State* into State. The
// usual pimpl completes State in one file, so any function that names the class fails to link.
//
//   clang++ -std=c++20 -fsafe-cxx -c -DDEFINE_STATE 01-pimpl-link-error.cpp -o a.o
//   clang++ -std=c++20 -fsafe-cxx -c 01-pimpl-link-error.cpp -o b.o
//   clang++ a.o b.o
//   Undefined symbols: ___safecxx_defined_without_safe_cxx_or_differently._Z7size_ofRK6Widget...
//
// Expected: links. Only the pointer is part of Widget's layout.
class [[gsl::Owner]] Widget {
  public:
    __unsafe Widget();
    Widget(const Widget&) = delete;
    Widget& operator=(const Widget&) = delete;
    __unsafe ~Widget();

  private:
    struct State;
    State* state_ = nullptr;
};
int size_of(const Widget& w);

#ifdef DEFINE_STATE
struct __unsafe Widget::State {
    int n = 3;
};
Widget::Widget() : state_(new State()) {}
Widget::~Widget() {
    delete state_;
}
int size_of(const Widget&) {
    return 3;
}
#else
int main() {
    Widget w;
    return size_of(w) - 3;
}
#endif
