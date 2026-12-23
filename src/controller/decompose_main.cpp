#include "controller/decompose.hpp"

#include <filesystem>
#include <iostream>

int main(int argc, char **argv) {
  if (argc != 2) {
    std::cerr << "Usage: turtle-decompose RUN_DIRECTORY\n";
    return 2;
  }
  try {
    turtle::submission::write_stage_decomposition(std::filesystem::canonical(argv[1]));
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "turtle-decompose: " << e.what() << '\n';
    return 1;
  }
}
